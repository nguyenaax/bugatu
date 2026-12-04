# -*- coding: utf-8 -*-
"""Threat media digest, phase 1: discovery only.

Pulls the configured feeds (news and research RSS or Atom, and CISA's KEV catalog
JSON), keeps the items about vulnerabilities and their exploitation, links them into
stories, sorts the stories into lanes (reported exploitation with its supply chain
group, probing, new flaws, research), and writes a dated HTML issue listing every
source that covered each story, with panels for CISA KEV and each feed's state. issue.py renders the pages from the
issue data saved under state/issues/. Keeps seen-state so a later run
shows only what is new, and story state so tomorrow's coverage joins today's story.

A story is one flaw or campaign. It holds every key its coverage carries: CVE ids,
advisory ids, and flaw names, coined (PHP2Shell) or quoted ('Silent Train'). Items join
by those keys, by the product name of a KEV entry the story holds, or loosely by vendor
and product when they carry no key at all. A story grouped by vendor and product alone,
and an unlinked item reporting attacks or probing, has its articles fetched before the
build for the CVE each is about (article_ids), saved in the run's inputs. link_stories() has the rules, including why two stories never merge. Every item keeps its own headline, and a note says when it
joined on a product name, loosely, or sits in two stories, so a bad link is obvious.

Items that are not about a vulnerability or its exploitation are listed on the issue's
Left out page with the reason. Nothing is dropped.

Social posts (Bluesky and Mastodon profile RSS) are unverified, so they never reach
link_stories: link_social() puts each one beside the stories it mentions, quoted as
written, and a post never opens, names or counts as coverage for a story. Its wording
does count toward the story's lane (attach_posts), named as a post; a sensor network's
sighting (feeds.json 'telemetry') reads as probing.

Two things this deliberately does NOT do:

  * It does not rank by priority. Source count is printed as a fact about a story,
    never as a priority score. How many outlets picked a story up tells you it is
    newsworthy, not that it is dangerous. The daily page sorts by newest activity; the
    weekly page orders its story cards by coverage and labels that as coverage. A priority marker read from exploitation,
    reach and change (priority.py) is computed and saved in the issue data; since
    2026-11-17, after two shadow reviews, the daily page shows its Investigate today
    rows in a side panel, and Watch and Read only stay off the page. Its version 2, the scorecard (scorecard.py), runs beside it in shadow mode on two keyless
    lookups made before the build (lookups.py: the CVE record, the WordPress.org plugin
    page); --no-lookups turns it off.
  * It does not blend sources. Each source gets its own line with its own headline
    and link. A blended paragraph is how one outlet's claim ends up attributed to
    another.

Parsing, extraction, linking and lanes are deterministic, so they cost nothing and are
testable. The model calls are optional, need GEMINI_API_KEY, and are checked by code:
summary.py drafts a short summary of each story card and a week in brief, where every
sentence names one source and code checks it against that source's text, dropping any
sentence that fails; proposes groups among the items no rule linked; and gives the
Reported exploitation lane, its Supply chain group included, a second read that flags
an item and, since 2026-11-17, moves one out of the lane when its 'no attack' verdict
quotes none of the lane's attack, probing or supply chain phrases, 'in the wild' or a
honeypot word (read_guard; bare 'exploitation' left that list the same day).
Without a key no model is called.

Usage:
    python digest.py                 # what is new since the last run: the day's first
                                     # run makes its issue, a later run updates it
    python digest.py --all           # ignore seen-state, digest everything in the feeds
                                     # (turned away on a day that has an issue)
    python digest.py --days 3        # only items published in the last 3 days
    python digest.py --triage-list   # CVE ids only, for cve-batch-triage
    python digest.py --watchlist     # stories with no CVE id yet, worth re-checking
    python digest.py --no-save       # preview: digests/preview.html, nothing saved (on a
                                     # day with an issue, the update it would make)
    python digest.py --no-summary    # no model call, even with a key set
    python digest.py --profile PATH  # another team profile for the priority marker
    python digest.py --priority      # the newest issue's shadow priority marker
    python digest.py --priority 2026-11-01   # a given day's
    python digest.py --no-lookups    # skip the scorecard's lookups (version 2 off)
    python digest.py --replay        # remake every issue that saved its inputs, with today's rules
    python digest.py --replay 2026-11-03     # from a given day to the newest
    python digest.py --replay 2026-11-23 --regroup   # and call the AI grouping again on that day
    python digest.py --update-queue  # research behind the coverage (needs DIGEST_ANALYSIS_DIR)
    python digest.py --leads CVE-2026-90436           # that CVE's Bugatu items since its research capture
    python digest.py --leads CVE-2026-90436 --urls    # its research-team pages only, for update_plan.py --known
"""
import argparse, copy, hashlib, html, io, ipaddress, json, os, re, shutil, socket, subprocess, sys, time, traceback
import itertools, unicodedata
import urllib.request, urllib.error, urllib.parse
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta
from email.utils import parsedate_to_datetime

import desk  # the private research layer's pages (only with DIGEST_ANALYSIS_DIR)
import issue  # the HTML pages; scripts/ is on the path
import lookups  # the scorecard's keyless lookups (CVE record, WordPress.org), run before the build
import priority  # the story priority marker, in shadow mode
import published  # the analyst's reports published on GitHub, shown on the public pages
import reportpages  # Bugatu's own page for each published report
import research  # the private research layer: the analyst's CVE research joined to the stories
import scorecard  # version 2 of the marker, the scorecard, in shadow mode beside version 1
import summary  # the optional cited AI summary

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
STATE = os.path.join(ROOT, 'state', 'seen.json')
OUTDIR = os.path.join(ROOT, 'digests')

UA = ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
      '(KHTML, like Gecko) Chrome/140.0 Safari/537.36')
ATOM = '{http://www.w3.org/2005/Atom}'
DC = '{http://purl.org/dc/elements/1.1/}'
CVE_RE = re.compile(r'\bCVE-(\d{4})-(\d{4,7})\b', re.I)
TRACKING = re.compile(r'[?&](utm_[a-z]+|m|ref|source)=[^&]*', re.I)
TAGS = re.compile(r'<[^>]+>')
INLINE_TAGS = re.compile(r'</?(?:a|span|strong|em|b|i|code)\b[^>]*>', re.I)
CDATA = re.compile(r'<!\[CDATA\[(.*?)\]\]>', re.S)
CDATA_OPEN = re.compile(r'<!\[CDATA\[')


# Feed and page text comes from servers the project does not control, and the markup
# patterns above and in parse_lenient, nitter_quote and article_paras ran on it before any
# length cap. Run on a whole string, each slowed with the square of its length on hostile
# input: a run of '<' with no '>', or of opening tags with no closing tag, was rescanned to
# the end from every '<' (the security review of PR 115, finding F1, 2026-11-23: 160,000
# characters of '<' in one description took 14.5 s, and about 1.3 MB would pass the
# scheduled task's 15-minute cut-off). The helpers below run the same patterns in time
# that grows in step with the length, and find exactly what the patterns found before, so
# no cleaned title, summary or paragraph changes.

def strip_tags(pattern, repl, s):
    """pattern.sub(repl, s) for a tag pattern whose every match ends at its first '>'
    (TAGS, INLINE_TAGS), in linear time. Nothing past the last '>' can match, so that tail
    is kept as it is; before it, a scan from a '<' stops at the next '>' and either matches
    there or fails at once (an empty '<>', a name INLINE_TAGS does not strip). Only for such
    patterns: one whose match can run past its first '>' would lose matches in the tail."""
    end = s.rfind('>') + 1
    return pattern.sub(repl, s[:end]) + s[end:] if end else s


def tag_blocks(pattern, opener, text):
    """pattern.finditer(text), in linear time, for a pattern of the form
    '<name ...>body</name>' with a lazy body (BODY_SKIP, PARA_RE, the feed items). opener is
    the pattern's opening without its tail: the '<' and the name, with the name in group 1
    when the pattern allows several, none of them a prefix of another.

    Every match still comes from pattern itself, tried at each place opener finds, so what
    is found is unchanged. The one difference: once pattern fails at a name's opening tag,
    that name is not tried again. A failure means no closing tag for it follows the tag's
    '>', and every later opening tag's '>' is no earlier, so each later try would fail too,
    after scanning to the end of the text. That holds only when the pattern uses re.S, so
    its body can cross a newline, and matches no empty string. Names are compared
    lower-cased, which tells them apart at least as finely as the pattern's backreference
    does under re.I ('İ' and 'i' get two keys, which costs one more scan at most)."""
    dead, pos = set(), 0
    while True:
        m = opener.search(text, pos)
        if not m:
            return
        name = m.group(1).lower() if opener.groups else ''
        if name not in dead:
            hit = pattern.match(text, m.start())
            if hit:
                yield hit
                pos = hit.end()
                continue
            dead.add(name)
        pos = m.start() + 1


def first_block(pattern, opener, text):
    """pattern.search(text), in linear time, for the patterns tag_blocks takes."""
    return next(tag_blocks(pattern, opener, text), None)


# Pictographs, dingbats, and the joiners and selectors that glue them together.
# The Hacker News opens its recap headlines with one.
EMOJI = re.compile('[\U0001F000-\U0001FAFF\u2600-\u27BF\u2B00-\u2BFF\uFE0F\u200D]')

# Google Threat Intelligence and the ZDI blog put whole posts in the summary, up to
# 70,000 characters. Past this length a summary is an article body: its CVE list reads
# as a bulletin and it buries the lede, so it is cut at a word boundary. 800 was tried
# first and cut the second CVE out of The Hacker News's PHP2Shell and Brotli summaries,
# which run past 1,000 characters.
SUMMARY_MAX = 1500
# Headlines are cut the same way past this length (since 2026-11-23). The
# longest saved headline from Oct 30 to Nov 23 was 153 characters (a CISA KEV title), so
# no real headline is cut; the cap is for a feed whose title field carries a whole
# article, which the word patterns would read in full.
TITLE_MAX = 300

# KEV entries older than this are history, not news, even when the run has no window.
KEV_MAX_AGE_DAYS = 30
KEV_PAGE = 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=%s'

# A feed that returns no items at all for this long is reported as possibly abandoned.
# A feed with items that are merely old is reported as quiet, never abandoned: research
# teams such as watchTowr post every few weeks.
ABANDONED_AFTER_DAYS = 14

# A social feed with at least this many dated posts counts as full for the gap reading
# in note_feed: Nitter and Mastodon feeds hold about 20.
GAP_MIN_POSTS = 15

# A story with no new item for this long drops out of state, so a name reused months
# later for a different flaw starts a new story instead of reviving the old one.
STORY_IDLE_DAYS = 30

# A name the press put in quotes ('Silent Train', 'Gheist') becomes a story key once a
# second headline uses it, quoted or not. Up to four capitalised words.
QUOTED = re.compile(r"['‘\"“]([A-Z][\w.-]*(?: [A-Z][\w.-]*){0,3})['’\"”]")
# a quoted phrase keys only when it looks like a name: two or more words ('Silent
# Train'), a digit, or mixed case inside a word ('SignDrop', 'SSHole'); a lone word such
# as "Critical", "Vulnerability" or "URGENT" is ordinary headline emphasis
QUOTED_NAME_SHAPE = re.compile(r' |\d|[a-z][A-Z]|[A-Z]{2}[a-z]')
# the name-like marks other than a space: a phrase with none ('Patch Tuesday') is plain
# words, and only a headline quoting it counts as an outlet behind it (names P4, R2)
PHRASE_NAME_MARK = re.compile(r'\d|[a-z][A-Z]|[A-Z]{2}[a-z]')


# --------------------------------------------------------------------------- fetch

# What one feed may send (a security review, 2026-11-12). The read used to have no size
# cap and no overall deadline, and the socket timeout covers each read, not the whole
# body, so a server sending a byte every few seconds held the run until Task Scheduler
# stopped it at 15 minutes, with no issue that day. The KEV catalog, the biggest feed,
# is under 2 MB; the deadline is the whole body's, the timeout each read's.
FEED_LIMIT = 16 * 1024 * 1024
FEED_DEADLINE = 90


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuses every redirect, which urllib then raises as an HTTPError. For Nitter
    instances, which the project does not run: a redirect could point the scheduled run
    at this machine's own services or the home network (the same review)."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


NO_REDIRECTS = urllib.request.build_opener(NoRedirect)


def fetch(url, timeout=25, limit=FEED_LIMIT, deadline=FEED_DEADLINE, redirects=True):
    """A feed's bytes. Raises when the body runs past limit bytes or takes more than
    deadline seconds in all, so a slow or endless response fails like any other error
    (an X feed then moves to its next instance). redirects=False refuses redirects;
    otherwise a redirect is followed only to a public web address, as a page's is
    (PublicRedirect), and any other is refused as an HTTPError, so a feed's server
    cannot point the scheduled run at this machine's own services or the home network
    (the social feeds change's security review, 2026-12-02, L1). The feed's own address
    is feeds.json's and is not checked. What the deadline does not cover: a server that
    stalls inside its headers is held only by the per-read timeout."""
    req = urllib.request.Request(url, headers={
        'User-Agent': UA,
        'Accept': 'application/rss+xml, application/xml, text/xml, */*',
    })
    end = time.monotonic() + deadline
    opened = PAGE_OPENER.open if redirects else NO_REDIRECTS.open
    chunks, size = [], 0
    with opened(req, timeout=timeout) as r:
        while True:
            if time.monotonic() > end:
                raise TimeoutError('no full response in %d s' % deadline)
            # read1 returns after one read from the socket, so a slow sender cannot hold
            # a single call for longer than the timeout
            b = r.read1(65536)
            if not b:
                break
            size += len(b)
            if size > limit:
                raise ValueError('response over %d bytes' % limit)
            chunks.append(b)
    return b''.join(chunks)


def text_of(el, *names):
    for n in names:
        found = el.find(n)
        if found is not None and (found.text or '').strip():
            return found.text.strip()
    return ''


def clean(s, title=False, inline=False):
    """Feed text to plain text: markup out, entities decoded, whitespace collapsed.

    Markup is stripped on both sides of the unescape because feeds escape twice:
    Dark Reading's titles arrive as 'Risks &amp;amp; Rewards' and ISC's as
    'Looking for a Language &#x5b;Guest Diary&#x5d;', which one pass leaves visible.
    Titles also lose emoji, so a headline reads the same whichever outlet wrote it.

    inline (social posts) drops inline tags without a space: Mastodon splits every link
    into spans, and a space per tag turned github.com/mastodon/mastodon/issues into
    'https:// github.com/mastodon/mastodon/i ssues'.
    """
    s = s or ''
    if inline:
        s = strip_tags(INLINE_TAGS, '', s)
    s = strip_tags(TAGS, ' ', s)
    s = html.unescape(s)
    s = strip_tags(TAGS, ' ', s)
    if title:
        s = EMOJI.sub('', s)
    return re.sub(r'\s+', ' ', s).strip()


def shorten(s, limit=SUMMARY_MAX, space=' '):
    """s cut at a word boundary past limit, ending in an ellipsis after `space`. A headline
    passes a no-break space, so the ellipsis never wraps onto a line of its own (ui-reviewer,
    2026-11-23); summaries keep the plain space their saved copies already carry."""
    if len(s) <= limit:
        return s
    cut = s[:limit].rsplit(' ', 1)[0]
    return cut.rstrip(' ,;:') + space + '\u2026'


def make_item(source_id, source_name, title, link, summary, raw_date, cats=(), inline=False, author=''):
    return {
        'source_id': source_id,
        'source': source_name,
        'author': clean(author),
        'categories': [c for c in (clean(c) for c in cats) if c],
        'title': shorten(clean(title, title=True), TITLE_MAX, ' '),
        'link': (link or '').strip(),
        'summary': shorten(clean(summary, inline=inline)),
        'published': parse_date(raw_date),
    }


def atom_link(it):
    """The entry's own page: rel="alternate", or a link with no rel at all."""
    for a in it.findall('%slink' % ATOM):
        if a.attrib.get('rel', 'alternate') == 'alternate' and a.attrib.get('href'):
            return a.attrib['href']
    return ''


def parse_feed(body, source_id, source_name, inline=False):
    """Return a list of item dicts. Handles RSS 2.0 and Atom.

    Malformed XML falls back to parse_lenient, and the items it returns carry
    'lenient': True so the sources section can say how the feed was read.
    """
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return parse_lenient(body, source_id, source_name)
    out = []
    for it in (root.findall('.//item') or root.findall('.//%sentry' % ATOM)):
        out.append(make_item(
            source_id, source_name,
            text_of(it, 'title', '%stitle' % ATOM),
            text_of(it, 'link', 'guid') or atom_link(it),
            text_of(it, 'description', '%ssummary' % ATOM, '%scontent' % ATOM),
            text_of(it, 'pubDate', '%spublished' % ATOM, '%supdated' % ATOM, '%sdate' % DC),
            [c.text for c in it.findall('category') if c.text], inline=inline,
            author=text_of(it, '%screator' % DC, 'author', '%sauthor/%sname' % (ATOM, ATOM))))
    return out


LENIENT_ITEM = re.compile(r'<(item|entry)\b[^>]*>(.*?)</\1>', re.S | re.I)
LENIENT_ITEM_OPEN = re.compile(r'<(item|entry)\b', re.I)
LENIENT_CATEGORY = re.compile(r'<category\b[^>]*>(.*?)</category>', re.S)
LENIENT_CATEGORY_OPEN = re.compile(r'<category\b')
LENIENT_FIELDS = {}


def lenient_field(name):
    """The (pattern, opener) pair parse_lenient reads a field with, compiled once per name
    rather than on every item."""
    pair = LENIENT_FIELDS.get(name)
    if pair is None:
        pair = LENIENT_FIELDS[name] = (re.compile(r'<%s\b[^>]*>(.*?)</%s>' % (name, name), re.S | re.I),
                                       re.compile(r'<%s\b' % name, re.I))
    return pair


LINK_OPEN = re.compile(r'<link\b')
REL_ALTERNATE = 'rel="alternate"'
HREF_OPEN = 'href="'


def link_href(block, rel):
    """What re.search(r'<link\\b[^>]*rel="alternate"[^>]*href="([^"]+)"', block) captures
    (rel True), or the same pattern without rel="alternate" (rel False), or None, in linear
    time. The two greedy [^>]* made the pattern backtrack across the whole tag from every
    '<link', worse than quadratic on a tag of repeated rel="alternate" with no href.

    The pattern's answer, worked out from how it backtracks: in the stretch from the end of
    '<link' to the next '>' (or the end of the block), the last href=" that opens a
    non-empty value with a closing quote after it (the value may run past the '>'),
    provided the first rel="alternate" ends at or before it. When a '<link' has none,
    neither does any later '<link' before the same '>', so the search goes on after it."""
    pos = 0
    while True:
        m = LINK_OPEN.search(block, pos)
        if not m:
            return None
        gt = block.find('>', m.end())
        stop = len(block) if gt < 0 else gt
        low = m.end()
        if rel:
            r = block.find(REL_ALTERNATE, m.end(), stop)
            low = r + len(REL_ALTERNATE) if r >= 0 else None
        if low is not None:
            h = block.rfind(HREF_OPEN, low, stop)
            while h >= 0:
                v = h + len(HREF_OPEN)
                if v < len(block) and block[v] != '"':
                    q = block.find('"', v)
                    if q >= 0:
                        return block[v:q]
                h = block.rfind(HREF_OPEN, low, h)
        if gt < 0:
            return None
        pos = gt + 1


def parse_lenient(body, source_id, source_name):
    """Regex reading of a feed that strict XML parsing rejects.

    Rapid7's blog feed carries a raw '<SESSION_ID>' in a code sample outside CDATA, and
    ElementTree refuses the whole file for it. Item boundaries and the handful of
    fields read here survive that kind of damage. Raises ValueError when no item is
    found, so a page that is not a feed at all still reports as a failure.
    """
    text = body.decode('utf-8', 'replace') if isinstance(body, bytes) else body

    def xml_text(raw):
        # What an XML parser would hand back: CDATA verbatim, everything else with
        # one level of entities decoded. clean() then treats it like parsed text.
        parts, pos = [], 0
        for c in tag_blocks(CDATA, CDATA_OPEN, raw):
            parts.append(html.unescape(raw[pos:c.start()]))
            parts.append(c.group(1))
            pos = c.end()
        parts.append(html.unescape(raw[pos:]))
        return ''.join(parts).strip()

    def field(block, *names):
        for n in names:
            m = first_block(*lenient_field(n), block)
            if m:
                v = xml_text(m.group(1))
                if v:
                    return v
        return ''

    out = []
    for m in tag_blocks(LENIENT_ITEM, LENIENT_ITEM_OPEN, text):
        block = m.group(2)
        link = field(block, 'link', 'guid')
        if not link:
            link = link_href(block, rel=True) or link_href(block, rel=False) or ''
        it = make_item(
            source_id, source_name, field(block, 'title'), html.unescape(link),
            field(block, 'description', 'summary', 'content'),
            field(block, 'pubDate', 'published', 'updated', 'dc:date'),
            [xml_text(c.group(1)) for c in tag_blocks(LENIENT_CATEGORY, LENIENT_CATEGORY_OPEN, block)],
            author=field(block, 'dc:creator', 'author'))
        it['lenient'] = True
        out.append(it)
    if not out:
        raise ValueError('not well-formed XML and no items found')
    return out


def kev_record(v):
    """One KEV catalog entry's fields, as stories and the priority marker keep them.

    forensic_triage is 'Yes' when CISA asks agencies to check for compromise, not only
    to patch (new with BOD 26-04; 25 of the 37 entries added Sep 30 to Oct 30 said Yes).
    """
    return {
        'cve': v.get('cveID', '').upper(), 'vendor': v.get('vendorProject', ''), 'product': v.get('product', ''),
        'date_added': v.get('dateAdded', ''), 'due': v.get('dueDate', ''),
        'ransomware': v.get('knownRansomwareCampaignUse', ''),
        'name': v.get('vulnerabilityName', ''),
        'forensic_triage': v.get('forensicTriage', ''), 'cwes': list(v.get('cwes') or []),
    }


def parse_kev(body, source_id, source_name, now=None, catalog=None, release=None):
    """CISA's KEV catalog JSON, as one item per entry added in the last KEV_MAX_AGE_DAYS.

    Each item links to the entry on CISA's catalog page rather than the JSON, and
    carries the entry's fields under 'kev' for the story header.

    A catalog dict, when given, receives every entry by CVE, however old. Only the
    priority marker reads it: a story's CVE can sit in KEV from before the window, as
    BeyondTrust Remote Support's CVE-2026-102764 did (added Oct 16, written up by
    Rapid7 on Oct 30, shown under 'New flaws, no attacks reported' on Oct 31).

    A release dict, when given, receives the catalog file's own release time and version
    (its top-level dateReleased and catalogVersion) as {'released', 'version'}, for the
    run log (the afternoon update's spec, K2: when CISA published what the run read). It
    is kept apart from the items and the catalog, so the saved issue does not change, and
    filled only once every entry has parsed: a file that fails to parse records no release.
    """
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=KEV_MAX_AGE_DAYS)
    out = []
    doc = json.loads(body)
    for v in doc.get('vulnerabilities', []):
        rec = kev_record(v)
        if catalog is not None and rec['cve']:
            catalog[rec['cve']] = rec
        added = parse_date(v.get('dateAdded', ''))
        if added is None or added < cutoff:
            continue
        cve = rec['cve']
        it = make_item(
            source_id, source_name,
            '%s added to CISA KEV: %s' % (cve, v.get('vulnerabilityName', '')),
            KEV_PAGE % cve, v.get('shortDescription', ''), v.get('dateAdded', ''))
        it['kev'] = rec
        out.append(it)
    if release is not None:
        release.update(released=doc.get('dateReleased'), version=doc.get('catalogVersion'))
    return out


# ------------------------------------------------------------------- X via Nitter

# X accounts are read through public Nitter instances' RSS (the analyst's X spec,
# 2026-11-12): the paid X API was declined, and the accounts below
# post on X alone. Each feed tries up to NITTER_TRIES instances from feeds.json's
# 'nitter_instances', starting at a different one per feed so no instance takes every
# request, and gives up on an instance after NITTER_TIMEOUT seconds a read or
# NITTER_DEADLINE in all. When none answers, the feed fails like any other and the run
# goes on.
#
# The instances are volunteer mirrors the project does not control, so one could serve
# made-up posts (a security review, 2026-11-12). Each feed is read from the first
# instance that answers and checked against the next one that does (load_x): only a post
# both served with the same text is 'agreed', and only an agreed post can use the
# researcher rule or give a first-post line. No X post moves a lane (lane_detail), none
# is offered to the AI summary, and no redirect is followed.
NITTER_TRIES = 6  # the whole list today, so the check finds a second instance wherever it sits
NITTER_TIMEOUT = 15
NITTER_DEADLINE = 30
X_STATUS = 'https://x.com/%s/status/%s'
REPOST = re.compile(r'^RT by @\w+:\s*')
# Nitter's title prefixes, which are not the account's words: its own pinned post, and a
# reply ('R to @handle:'), its own thread or, on a feed that includes them, someone else's
PINNED = re.compile(r'^Pinned:\s*')
REPLY = re.compile(r'^R to @\w{1,15}:\s*')
BLOCKQUOTE = re.compile(r'<blockquote>(.*?)</blockquote>', re.S)
BLOCKQUOTE_OPEN = re.compile(r'<blockquote>')


def nitter_quote(desc):
    """(handle, x.com link) of the post a Nitter item quotes, or None. Nitter puts a quoted
    post in a <blockquote> after the account's own text, its link in a <cite> on the
    instance's own host. The handle shown is the one in that link, so the name and the
    link never disagree."""
    m = first_block(BLOCKQUOTE, BLOCKQUOTE_OPEN, desc or '')
    if not m:
        return None
    cite = re.search(r'<cite>\s*<a href="https?://[^/"]+/(\w{1,15})/status/(\d+)', m.group(1))
    if not cite:
        return None
    return {'handle': cite.group(1), 'link': X_STATUS % (cite.group(1), cite.group(2))}


def to_x_links(text, hosts):
    """Links to a Nitter instance, rewritten to x.com: the page never sends a reader to
    the instance a post happened to be read through."""
    for h in hosts:
        text = re.sub(r'https?://%s/' % re.escape(h), 'https://x.com/', text, flags=re.I)
    return text


def parse_nitter(body, feed, host, hosts=()):
    """One X account's posts from a Nitter instance's RSS.

    The post is the item's <title>: the account's own words. <description> adds the text
    of a post it quotes and of a link card, which are other people's words, so they are
    never read as the account's (a 2026-11-11 MSNightmare2000 post quoting @POC_Crew; the
    SignDrop post's GitHub card). A quoted post is kept only as its author and x.com link
    ('quoting'). When a post has no text of its own, Nitter's title is a stand-in (the
    link card's headline, or 'Image'), so a description that does not open with the
    account's own <p> gives the post no text. Reposts ('RT by @handle:') are dropped (the
    analyst, 2026-11-12); replies ('R to @handle:') are kept with the prefix removed and
    'reply' set, and a pinned post loses its 'Pinned:' and is marked 'pinned', since it
    can be months old. Each post's link is built from its guid, the X post id, as
    https://x.com/<handle>/status/<id>, so the same post read through two instances is
    one post to the seen-state. 'feed_size' is how many items the feed held, reposts
    included, for note_feed's gap reading.

    Raises ValueError when the response is not the account's feed: a page that is not
    RSS, a channel that names another account, or a feed with no items."""
    handle = feed['handle']
    root = ET.fromstring(body)
    chan = root.find('channel')
    title = (chan.findtext('title') if chan is not None else '') or ''
    if not re.search(r'@%s\b' % re.escape(handle), title, re.I):
        raise ValueError('not the feed of @%s (%r)' % (handle, title[:60]))
    raw = chan.findall('item')
    if not raw:
        raise ValueError('no posts in the feed')
    hosts = set(hosts) | {host}
    out = []
    for it in raw:
        text = it.findtext('title') or ''
        if REPOST.match(text):
            continue
        guid = (it.findtext('guid') or '').strip()
        if not guid.isdigit():
            m = re.search(r'/status/(\d+)', it.findtext('link') or '')
            guid = m.group(1) if m else ''
        if not guid:
            continue
        pinned = bool(PINNED.match(text))
        text = PINNED.sub('', text, count=1)
        is_reply = bool(REPLY.match(text))
        text = REPLY.sub('', text, count=1)
        desc = it.findtext('description') or ''
        if not desc.lstrip().startswith('<p>'):
            text = ''
        p = make_item(feed['id'], feed['name'], '', X_STATUS % (handle, guid), to_x_links(text, hosts),
                      it.findtext('pubDate') or '', inline=True, author=handle)
        if is_reply:
            p['reply'] = True
        if pinned:
            p['pinned'] = True
        q = nitter_quote(desc)
        if q:
            p['quoting'] = q
        p['via'] = host
        p['feed_size'] = len(raw)
        out.append(p)
    return out


def nitter_order(instances, index):
    """The instances one X feed tries, at most NITTER_TRIES, starting at index modulo
    their number, so feeds spread over the instances."""
    if not instances:
        return []
    n = index % len(instances)
    return (instances[n:] + instances[:n])[:NITTER_TRIES]


def post_reading(p):
    """What two instances must agree on for a post: its text and the post it quotes."""
    return p['summary'], (p.get('quoting') or {}).get('link')


def load_x(feed, instances, index):
    """(items, error, via) for an X feed: the posts of the first instance in nitter_order
    that gives the account's feed, checked against the next instance that does. A post
    the second served with the same text and quote is marked 'agreed' (the analyst,
    2026-11-12, after a security review: one mirror alone could make a post up). When
    only one instance answers, the feed still loads and no post is agreed. via names the
    instance read and the one that checked it, apart from the items, so a feed of
    nothing but reposts still says who answered. The error names every instance tried."""
    tried, reads = [], []
    for host in nitter_order(instances, index):
        try:
            body = fetch('https://%s/%s/rss' % (host, feed['handle']), timeout=NITTER_TIMEOUT,
                         deadline=NITTER_DEADLINE, redirects=False)
            reads.append((host, parse_nitter(body, feed, host, instances)))
        except Exception as e:
            tried.append('%s %s' % (host, type(e).__name__))
            continue
        if len(reads) == 2:
            break
    if not reads:
        return [], 'no Nitter instance answered (tried %s)' % (', '.join(tried) or 'none: no instances listed'), ''
    host, items = reads[0]
    if len(reads) < 2:
        return items, None, host
    other = {p['link']: post_reading(p) for p in reads[1][1]}
    for p in items:
        if other.get(p['link']) == post_reading(p):
            p['agreed'] = True
    return items, None, '%s, checked against %s' % (host, reads[1][0])


def load_feed(feed, now=None, catalog=None, instances=(), index=0):
    """Fetch and parse one feed. Returns (items, error). Never raises. See load_feed_via."""
    return load_feed_via(feed, now, catalog, instances, index)[:2]


def load_feed_via(feed, now=None, catalog=None, instances=(), index=0, release=None):
    """(items, error, instance): fetch and parse one feed. Never raises.

    catalog, when given, is filled with the whole KEV catalog by the kev-json feed, and
    release with the catalog file's release time and version (parse_kev). instances and
    index are for an X feed ('platform': 'X'): the Nitter instances and the feed's place
    among the X feeds (load_x); instance is the one that answered, '' for any other feed."""
    via = ''
    try:
        if feed.get('platform') == 'X':
            items, err, via = load_x(feed, list(instances), index)
            if err:
                return [], err, ''
        else:
            body = fetch(feed['url'])
            if feed.get('format') == 'kev-json':
                items = parse_kev(body, feed['id'], feed['name'], now, catalog, release)
            else:
                items = parse_feed(body, feed['id'], feed['name'], inline=feed.get('kind') == 'social')
    except Exception as e:
        # the Sources panel shows this on hover, and an HTTP error's reason is the server's
        # own text: cut as a page read's error is (security review, 2026-12-02, L5)
        return [], '%s: %s' % (type(e).__name__, str(e)[:120]), ''
    for i in items:
        i['kind'] = feed.get('kind', 'news')
        if i['kind'] == 'social':
            i['social'] = True
        # flags the rules read later, saved with each item in the run's inputs so a
        # replay reads them too: see feeds.json's notes for what each one does
        for flag in ('headline_only', 'telemetry', 'researcher', 'relay'):
            if feed.get(flag):
                i[flag] = True
        if feed.get('left_out') == 'count':
            i['count_only'] = True
        if feed.get('titled'):
            fold_title(i)
        if feed.get('https_links') and i['link'].lower().startswith('http://'):
            # a feed that serves http:// links to https pages (The Hacker News's own
            # Blogger feed): the https link keeps the seen key the old feed gave
            i['link'] = 'https://' + i['link'][len('http://'):]
        if feed.get('platform') == 'X':
            # read through a mirror: never moves a lane or reaches the AI summary, and
            # only a post two instances agreed on keeps the researcher rule (load_x)
            i['mirror'] = True
            if not i.get('agreed'):
                i.pop('researcher', None)
    return items, None, via


def fold_title(i):
    """A titled social feed's item (feeds.json 'titled': Dark Web Informer's website, an
    article with a headline and an excerpt) in the shape of a profile post: the headline
    joined to the front of the summary and the title left empty. Every social reader
    (relay_noise, the page's post text, the grouping prompt, the second read) reads a
    post's summary alone, so a headline kept apart was lost: a sentencing headline over a
    clean excerpt escaped relay_noise, and a CVE id named only in the headline did not
    spare its post (the code review, 2026-12-02). Done at load, so the saved inputs carry
    the folded text and a replay reads it the same."""
    head = (i.get('title') or '').strip()
    if not head:
        return
    body = (i.get('summary') or '').strip()
    if body and not body.startswith(head):
        head += '' if head[-1] in '.!?…' else '.'
        i['summary'] = shorten(head + ' ' + body)
    else:
        i['summary'] = body or head
    i['title'] = ''


def parse_date(s):
    if not s:
        return None
    try:
        d = parsedate_to_datetime(s)
    except Exception:
        try:
            d = datetime.fromisoformat(s.replace('Z', '+00:00'))
        except Exception:
            return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.astimezone(timezone.utc)


def normalize_url(u):
    """Stable key for seen-state. Strips tracking params and trailing slash."""
    u = TRACKING.sub('', u or '')
    return u.split('#')[0].rstrip('?&').rstrip('/').lower()


# ------------------------------------------------------------------------- keying

def blob(item):
    """The text keys, signals and lanes are read from: headline and summary, or the
    headline alone for a feed whose summaries list other stories (headline_only)."""
    if item.get('headline_only'):
        return item['title']
    return '%s %s' % (item['title'], item['summary'])


def cves_in(item):
    """CVE ids in the headline or summary.

    Deliberately narrow. This is a discovery tip, so a miss costs an analyst nothing
    they would not have missed anyway, while a regex loose enough to catch
    'CVE 2026 85880' starts matching version strings and dates. An id that only the
    article text names reaches a story through article_ids instead, for stories
    grouped by vendor and product alone and for unlinked items reporting attacks.
    """
    return sorted({'CVE-%s-%s' % (m.group(1), m.group(2)) for m in CVE_RE.finditer(blob(item))})


def advisory_ids_in(item, keys):
    found = []
    for label, pat in keys['advisory_id_patterns'].items():
        if label.startswith('_'):
            continue
        for m in re.finditer(pat, blob(item), re.I):
            # normalise the namespace prefix only: GHSA and PYSEC suffixes are
            # canonically lower case, and upper-casing the whole id misquotes them.
            raw = m.group(0)
            head, sep, tail = raw.partition('-')
            found.append(head.upper() + sep + tail)
    return sorted(set(found))


# keys.json named_flaws entries (the names build, P1, 2026-11-25): one object per name.
# kind says what the name is for: a flaw, a technique that works like a flaw class, or an
# attack (a campaign, a worm, an exploit chain). ids are the CVE or advisory ids the
# name stands for, [] while not known, and checked says how they were checked, null only
# while ids is empty. variants are other spellings that key under the name; case: exact
# names (an ordinary word, a place) match only as written.
NAME_KINDS = ('flaw', 'technique', 'attack')
NAME_FIELDS = ('name', 'kind', 'ids', 'variants', 'case', 'until', 'vendor_product', 'named_by', 'first_named',
               'source', 'checked')
# A sequel marker straight after a name: a whole number from 2 to 9, or a version written
# '2.0', 'V2' or 'v3'. 'Citrix Bleed 2' is not Citrix Bleed, so the shorter name does not
# key it. A number followed by a counting word is a count, not a sequel: 'Log4Shell 4
# years later' and 'Log4Shell 3-year anniversary' are Log4Shell (spec S1.3, S1.4).
# After a space the word is plural ('2 flaws'), since 'Citrix Bleed 2 flaw' is the
# sequel's own headline; after a hyphen it may be singular ('3-year'). Only units and
# populations count: 'Citrix Bleed 2 exploits released' and '... attacks surge' are the
# sequel's headlines, so exploits, PoCs, patches and attacks are not on the list (code
# review recheck, 2026-11-25).
COUNTING_WORDS = ('year', 'month', 'week', 'day', 'hour', 'minute', 'time', 'flaw', 'bug', 'server', 'site',
                  'website', 'organization', 'organisation', 'victim', 'device', 'host', 'instance')
COUNTING_OTHER = ('vulnerabilities', 'companies', 'million', 'thousand', 'percent')
# Only a bare number can be a count: '2.0' and 'V2' are always versions.
COUNT_AFTER = r'(?:[ \t]+(?:(?:%s)(?:s|es)|%s)|-(?:(?:%s)(?:s|es)?|vulnerability|company|%s))\b' % (
    '|'.join(COUNTING_WORDS), '|'.join(COUNTING_OTHER), '|'.join(COUNTING_WORDS), '|'.join(COUNTING_OTHER))
_MARKER_END = r'(?=$|[^\w.]|\.(?!\d))'
SEQUEL_RE = re.compile(r'[ \t]+(\d\.\d%s|[Vv]\d%s|[2-9]%s(?!%s))' % (_MARKER_END, _MARKER_END, _MARKER_END,
                                                                   COUNT_AFTER), re.I)
# a name whose own last word is a bare sequel number ('Citrix Bleed 2', 'CitrixBleed 3')
ENDS_IN_SEQUEL = re.compile(r'[ \t][2-9]$')
COUNT_AFTER_RE = re.compile(COUNT_AFTER, re.I)


def sequel_after(text, end):
    """The sequel marker right after text[:end] ('2', '2.0', 'v3'), or None."""
    m = SEQUEL_RE.match(text, end)
    return m.group(1) if m else None


_NAME_PATTERNS = {}


def _name_pattern(form, exact):
    """The compiled whole-word pattern for a name form, kept for the process: the run
    reads every item against every known name, and past Python's own cache of 512
    patterns each scan would compile its forms again."""
    p = _NAME_PATTERNS.get((form, exact))
    if p is None:
        p = _NAME_PATTERNS[(form, exact)] = re.compile(r'(?<!\w)%s(?!\w)' % re.escape(form), 0 if exact else re.I)
    return p


def name_entries(keys):
    """keys.json named_flaws, the object entries (check_keys refuses any other shape)."""
    return [e for e in keys['named_flaws'] if isinstance(e, dict)]


def name_entry(name, keys):
    """The entry whose name or variant is name, ignoring case, or None."""
    low = name.lower()
    return next((e for e in name_entries(keys)
                 if low == e['name'].lower() or low in {v.lower() for v in e.get('variants') or []}), None)


def stray_learned(held, learned, keys):
    """The keys a saved story learned by a route the rules now forbid, in lower case
    (code recheck M-A, the analyst's choice: clean up on load). Before P2 the live
    PHP2Shell story learned Check Point CVE-2026-123039 through the name and the
    Linux Kernel story learned the KVM CVE-2026-99312 through the product; the bind
    would have put Known as PHP2Shell and Known as Fragnesia over their coverage.
    - learned through a listed name: anything but that name's ids or another listed
      flaw name (P4); through an attack name, anything;
    - learned by product or through a coined name, on a story tied to a listed flaw
      name (holding it or one of its ids): anything but that name's own ids (P3, and
      'teach no made-up name').
    - learned through a key that is itself dropped (the drop runs to a fixed point);
    - a learned listed flaw name the story keeps none of the ids of.
    The listed names a story is tied to come from the keys it holds with no learned
    record, so a learned listed id never vouches for itself (security recheck of
    90a7356, LOW 2). A key with no learned record (an item's own keys, a KEV
    listing) stays. Module level since P3, so the register's rebuild from stories.json
    (starting_register) drops what link_stories drops on load (P3 code review, M3)."""
    listed_ids = {}
    for e in name_entries(keys):
        if e['kind'] != 'attack':
            for i in e.get('ids') or []:
                listed_ids.setdefault(i.upper(), []).append(e)

    def entry_of(k):
        return name_entry(k, keys) if key_kind(k, keys) == 'name' else None

    def is_id(k):
        return key_kind(k, keys) in ('cve', 'id')

    def listed_flaw(e):
        return bool(e and e['kind'] != 'attack' and e.get('ids'))
    taught = {l.get('key', '').lower() for l in learned}
    names = set()
    for k in held:
        if k.lower() in taught:
            continue
        if listed_flaw(entry_of(k)):
            names.add(entry_of(k)['name'])
        if is_id(k):
            names |= {e['name'] for e in listed_ids.get(k.upper(), [])}
    own = {i.upper() for n in names for i in name_entry(n, keys)['ids']}
    drop = set()
    for l in learned:
        k, m, via = l.get('key', ''), l.get('match', ''), l.get('via')
        me = entry_of(m) if via == 'key' else None
        if me and (me['kind'] == 'attack' or me.get('ids')):
            if me['kind'] == 'attack' or not (k.upper() in {i.upper() for i in me['ids']}
                                              or listed_flaw(entry_of(k))):
                drop.add(k.lower())
        elif (names and k.upper() not in own and not listed_flaw(entry_of(k))
              and (via == 'product' or (via == 'key' and not is_id(m)))):
            drop.add(k.lower())
    while True:
        more = set()
        kept = {k.upper() for k in held if k.lower() not in drop}
        for l in learned:
            k, m = l.get('key', ''), l.get('match', '')
            if k.lower() in drop:
                continue
            e = entry_of(k)
            if m.lower() in drop or (listed_flaw(e) and not kept & {i.upper() for i in e['ids']}):
                more.add(k.lower())
        if not more:
            return drop
        drop |= more


def _name_forms(keys, extra=()):
    """(form, the name it keys, exact) for every listed name and variant, plus extra names
    no entry lists (a coined name, a saved story's name), longest first so 'Shai-Hulud
    2.0' is read before 'Shai-Hulud'."""
    forms = []
    for e in name_entries(keys):
        exact = e.get('case') == 'exact'
        for f in [e['name']] + list(e.get('variants') or []):
            forms.append((f, e['name'], exact))
    listed = {f.lower() for f, _, _ in forms}
    forms += [(x, x, False) for x in extra if x.lower() not in listed]
    return sorted(forms, key=lambda f: (-len(f[0]), f[0]))


def _scan_names(text, keys, extra=()):
    """(names found, spans keyed): each form as a whole word, longest first, a span read
    once (spec S1.2, S1.3, S1.6, S1.7).

    A form followed by a sequel marker keys nothing, but its span stays read, so a
    shorter form inside it does not key either; the coined-name pattern may still read
    it ('Log4Shell 2' is a new name). A form whose own last word is a sequel marker,
    followed by a counting word, is not read at all: 'Citrix Bleed 2 years later' is
    Citrix Bleed, the same reading an unlisted name gets."""
    found, taken, keyed = set(), [], []
    for form, name, exact in _name_forms(keys, extra):
        counted = ENDS_IN_SEQUEL.search(form)
        for m in _name_pattern(form, exact).finditer(text):
            if any(m.start() < b and a < m.end() for a, b in taken):
                continue
            if counted and COUNT_AFTER_RE.match(text, m.end()):
                continue
            taken.append(m.span())
            if not sequel_after(text, m.end()):
                found.add(name)
                keyed.append(m.span())
    return found, keyed


def named_text(item):
    """The text names are read from: the headline, then the summary on a line of its
    own, so a summary opening '3 things to know' is not read as a sequel marker after
    the headline's last word (blob() joins them with a space)."""
    if item.get('headline_only'):
        return item['title']
    return '%s\n%s' % (item['title'], item['summary'])


def named_in(item, keys):
    """Named flaws: the curated list, plus names matching the press's coining convention.

    The pattern matters more than the list. Security press names a flaw days before an
    id exists, and a name coined yesterday cannot be in a file written last month, so
    Click2Shell and Plugin4Shell are caught without anyone editing keys.json.

    A listed name matches as a whole word, in any case unless its entry says case:
    exact, and a variant keys under its entry's name. Until 2026-11-25 a name matched as
    a lowercase substring, so 'Citrix Bleed 2' keyed Citrix Bleed and 'a terrapin of a
    bug' keyed Terrapin. A coined name takes a sequel marker: 'CitrixBleed 3', and so
    does a listed one-word name the pattern also matches: 'Log4Shell 2'.
    """
    b = named_text(item)
    found, taken = _scan_names(b, keys)
    excl = {e.lower() for e in keys.get('coined_name_exclusions', [])}
    for m in re.finditer(keys['coined_name_pattern'], b):
        if m.group(0).lower() in excl or any(m.start() < y and x < m.end() for x, y in taken):
            continue
        seq = sequel_after(b, m.end())
        found.add('%s %s' % (m.group(0), seq) if seq else m.group(0))
    return sorted(found)


def name_in(item, name, keys, exact=False):
    """Where an item names a name key, 'title', 'summary' or None, by named_in's rules:
    whole words, longest first, variants, case: exact and the sequel rule. A name no
    entry lists (a coined name, a saved story's name) matches as a whole word in any
    case, or only as written when exact is set: a register name the coined pattern did
    not catch, whose story has gone ('Silent Shark' never keys 'a silent shark of a
    bug'; names P4). It stands in for mention() wherever a name key is matched."""
    e = name_entry(name, keys)
    extra = () if e else (name,)
    want = e['name'] if e else name
    forms = [f.lower() for f in ([e['name']] + list(e.get('variants') or []) if e else [name])]
    for where, text in (('title', item['title']), ('summary', None if item.get('headline_only') else item['summary'])):
        # the full scan only when a form is there at all: name_in runs once per known
        # name per item, and most items name none of them
        if text and any(f in text.lower() for f in forms) and want in _scan_names(text, keys, extra)[0]:
            if exact and not e and not _name_pattern(name, True).search(text):
                continue
            return where
    return None


def check_keys(keys):
    """The problems with keys.json's named_flaws, as a list of text ([] when none). main()
    stops on any before it locks or fetches: a plain string entry, the old shape, is one
    (spec S1.1), and so is a name or variant listed twice in any case."""
    out = []
    entries = keys.get('named_flaws')
    if not isinstance(entries, list):
        return ['named_flaws is not a list']
    seen = {}
    for i, e in enumerate(entries):
        if not isinstance(e, dict):
            out.append('named_flaws entry %d, %r, is not an object with name, kind, ids, source and checked'
                       % (i + 1, e))
            continue
        name = e.get('name')
        if not isinstance(name, str) or not name.strip():
            out.append('named_flaws entry %d has no name' % (i + 1))
            continue
        name = name.strip()
        extra = sorted(set(e) - set(NAME_FIELDS))
        if extra:
            out.append('%s: fields the list does not use: %s' % (name, ', '.join(extra)))
        if e.get('kind') not in NAME_KINDS:
            out.append('%s: kind is %r, not one of %s' % (name, e.get('kind'), ', '.join(NAME_KINDS)))
        ids = e.get('ids')
        if not isinstance(ids, list) or not all(isinstance(x, str) and x for x in ids):
            out.append('%s: ids is not a list of ids' % name)
            ids = []
        for x in ids:
            if key_kind(x, keys) == 'name':
                out.append('%s: %r is not a CVE or advisory id' % (name, x))
        if len({x.upper() for x in ids}) < len(ids):
            out.append('%s: an id is listed twice' % name)
        for f in ('source', 'checked'):
            if f not in e:
                out.append('%s: no %s' % (name, f))
        src = e.get('source')
        if 'source' in e and not (isinstance(src, str) and src.strip()):
            out.append('%s: source is empty' % name)
        elif isinstance(src, str) and '://' in src and not re.match(r'https?://', src):
            # a page address is http or https; the classics' 'classic list, ...' note is no address
            out.append('%s: source %r is not an http or https address' % (name, src))
        # the card's Known as line prints these (known_as_line), so a wrong type would stop
        # the run after fetching (security review of P2, 2026-11-25)
        for f in ('named_by', 'vendor_product'):
            if e.get(f) is not None and not (isinstance(e[f], str) and e[f].strip()):
                out.append('%s: %s is not text' % (name, f))
        first = e.get('first_named')
        if first is not None and not (isinstance(first, str) and (_iso_date(first) or re.fullmatch(r'\d{4}-\d{2}', first))):
            out.append('%s: first_named is not a YYYY-MM-DD date or a YYYY-MM month' % name)
        checked = e.get('checked')
        if checked is None and ids and 'checked' in e:
            out.append('%s: checked is null but ids are listed' % name)
        if checked is not None and not (isinstance(checked, dict) and _iso_date(checked.get('date'))
                                        and checked.get('how')):
            out.append('%s: checked is not {date: YYYY-MM-DD, how} or null' % name)
        variants = e.get('variants', [])
        if not isinstance(variants, list) or not all(isinstance(v, str) and v.strip() for v in variants):
            out.append('%s: variants is not a list of names' % name)
            variants = []
        for form in [e['name']] + variants:
            # a name with a space at either end, or two in a row, never matches a headline
            if form != form.strip() or '  ' in form:
                out.append('%s: %r has stray spaces' % (name, form))
        exact = e.get('case') == 'exact'
        if e.get('case', 'exact') != 'exact':
            out.append("%s: case is %r; the only value is 'exact'" % (name, e.get('case')))
        until = e.get('until')
        if until is not None and not _iso_date(until):
            out.append('%s: until is not a YYYY-MM-DD date' % name)
        mine = set()
        for form in [name] + [v.strip() for v in variants]:
            low = form.lower()
            other = seen.get(low)
            if other is not None:
                out.append('%r is listed twice (in %s and %s)' % (form, other, name))
            elif low in mine and not exact:
                # a case: exact entry may list another casing of itself ('TERRAPIN');
                # anywhere else the second casing adds nothing
                out.append('%r is listed twice in %s' % (form, name))
            mine.add(low)
        for low in mine:
            seen[low] = name
    return out


def _iso_date(s):
    """Is s a real YYYY-MM-DD date?"""
    if not (isinstance(s, str) and re.fullmatch(r'\d{4}-\d{2}-\d{2}', s)):
        return False
    try:
        datetime.strptime(s, '%Y-%m-%d')
    except ValueError:
        return False
    return True


def looks_like_vuln(item, keys):
    """Does this item read as vulnerability coverage at all?

    The heuristic tier only runs behind this gate, and the gate needs a strong signal.
    Weak words like patches, fixes, update and advisory appear in ordinary product news:
    on the first run they turned 'Microsoft fixes broken Excel copy and paste' and
    'September updates break File History backup' into vulnerability stories.

    Signals match as whole words, plural allowed. A plain substring test let 'rce'
    fire inside 'source' and 'commerce': on 2026-10-27 that made a Microsoft strategy
    piece a vulnerability story.
    """
    return has_word(blob(item).lower(), keys['strong_signals'])


def vendors_in(item, keys, title_only=True):
    """Vendors named in the item. Title only by default.

    A vendor in the summary is often a citation rather than the subject: the run of
    2026-09-21 made "CISO's Expert Guide to Agentic Pentesting" a Google Cloud story
    because its summary reads "(Mandiant, part of Google Cloud)". Every genuine find
    that day named its vendor in the headline.
    """
    hay = (item['title'] if title_only else blob(item)).lower()
    out = []
    for vendor in keys['vendors']:
        if vendor.startswith('_'):
            continue
        if re.search(r'\b%s\b' % re.escape(vendor.lower()), hay):
            out.append(vendor)
    return out


def vendor_key(item, keys):
    """Vendor, refined by product where one is detectable. None if no vendor matches.

    Product refinement matters: two unrelated Cisco flaws in one week would otherwise
    collapse into a single story. With it they separate as 'Cisco ISE' and 'Cisco IOS XE'.
    """
    low = item['title'].lower()
    generic = {g.lower() for g in keys.get('generic_products', [])}

    # vendor named in the headline: refine with a product when one is there too
    for vendor, products in keys['vendors'].items():
        if vendor.startswith('_'):
            continue
        if not re.search(r'\b%s\b' % re.escape(vendor.lower()), low):
            continue
        for p in products:
            if re.search(r'\b%s\b' % re.escape(p.lower()), low):
                return '%s %s' % (vendor, p)
        return vendor

    # vendor absent, product distinctive enough to stand alone. Six characters and not
    # an ordinary word: WooCommerce and NetScaler qualify, ONE, CA, ARM and NSA do not.
    for vendor, products in keys['vendors'].items():
        if vendor.startswith('_'):
            continue
        for p in products:
            if len(p) >= 6 and p.lower() not in generic:
                if re.search(r'\b%s\b' % re.escape(p.lower()), low):
                    return '%s %s' % (vendor, p)
    return None


def rollup_rescued(title, n):
    """Whether a patch roll-up headline is really coverage of the flaw it singles out.

    It must name a specific or exploited flaw (rollup_rescue_signals), name no scheduled
    batch such as Patch Tuesday (rollup_batch_patterns), and count no more than
    rollup_rescue_max_count fixed flaws. 'Apple Patches 2 Exploited Zero-Days' is
    rescued; 'Microsoft November 2026 Patch Tuesday fixes 1,235 flaws, Outlook zero-day'
    is not: the analyst wants roll-ups off the story cards (2026-11-11), and with no CVE
    id the rescued Patch Tuesday pieces became an AI-grouped card of their own.
    """
    if not any(re.search(r, title, re.I) for r in n.get('rollup_rescue_signals', [])):
        return False
    if any(re.search(p, title, re.I) for p in n.get('rollup_batch_patterns', [])):
        return False
    cap = n.get('rollup_rescue_max_count', 0)
    return all(int(c.replace(',', '') or 0) <= cap
               for p in n.get('rollup_count_patterns', []) for c in re.findall(p, title, re.I))


def noise_reason(item, keys):
    """Why this item should not create a story, or None.

    Roundups, sponsored guides and patch roll-ups all use vulnerability vocabulary
    without being coverage of one flaw. Left alone they produce a story per vendor
    they happen to mention.
    """
    n = keys['noise']
    title = item['title']
    for label, pats in n['title_patterns'].items():
        for p in pats:
            if re.search(p, title, re.I):
                if label == 'patch roll-up' and rollup_rescued(title, n):
                    return None   # about a few fixes, one of them singled out
                return label
    for label, pats in n.get('url_patterns', {}).items():
        if any(re.search(p, item.get('link', ''), re.I) for p in pats):
            return label
    for label, pats in n.get('author_patterns', {}).items():
        if any(re.search(p, item.get('author', ''), re.I) for p in pats):
            return label
    for c in item.get('categories', []):
        if c in n['excluded_categories']:
            return 'category: %s' % c
    # vendors in the headline only (since 2026-11-18): a summary listing an incident's
    # victims is not a roundup. The Optimizely supply chain attack (Nov 17) went to Left
    # out from BleepingComputer and SecurityWeek because their summaries name Zoom,
    # GitLab and Salesforce among the 178 sites hit; the roundups this rule caught before
    # name their vendors in the headline ('Adobe, Veeam, Juniper Networks Patch ...').
    if len(vendors_in(item, keys)) >= n['max_vendors_per_item']:
        return 'names %d vendors, reads as a roundup' % len(vendors_in(item, keys))
    if len(cves_in(item)) > n['max_cves_per_item']:
        return 'lists %d CVEs, reads as a bulletin' % len(cves_in(item))
    return None


# keys.json noise label for a Metasploit Wrap Up: Rapid7's roll-up of new exploit
# modules. It opens no story; the page lists it as one row under Research with its CVE
# ids, and the priority marker reads its modules (the analyst's pick, 2026-11-02).
MODULE_ROLLUP = 'exploit module roll-up'


def module_cves(noise):
    """The CVE ids, upper case, that this run's Metasploit Wrap Ups name."""
    return {c.upper() for i in noise if i.get('why') == MODULE_ROLLUP for c in cves_in(i)}


def item_keys(item, keys):
    """Exact keys an item carries: CVE ids, then advisory ids, then flaw names.

    A KEV entry keys on its own CVE only. The Linux kernel entry added 2026-10-28 names
    both PHP2Shell CVEs in its description because the flaws were chained, and keying on
    them would file the kernel entry under PHP2Shell.

    An item listing more CVEs than max_cves_per_item is a bulletin and carries no keys:
    one story per listed CVE would bury the real ones. A roundup (a weekly recap, a news
    digest) carries none either and goes to the Left out page with its reason: the
    analyst wants recaps kept off the page (2026-11-02), and under the cap a recap
    naming seven CVEs opened seven one-item stories. A Metasploit Wrap Up (MODULE_ROLLUP)
    carries none for the same reason; it shows as one row under Research instead (see
    issue_data). A guide, a sponsored piece or a patch roll-up keeps its ids, because a
    CVE is a CVE whatever shape the article is, but not its names.
    """
    if item.get('kev'):
        return [item['kev']['cve']]
    # an id read from the article text (article_ids) stands in only when the feed text
    # names none; it is never counted against the bulletin cap below, since the article
    # it came from may list a vendor's earlier flaws
    cves = cves_in(item) or ([item['article_cve']] if item.get('article_cve') else [])
    if len(cves) > keys['noise']['max_cves_per_item']:
        return []
    ids = cves + advisory_ids_in(item, keys)
    why = noise_reason(item, keys)
    if why in ('roundup', MODULE_ROLLUP):
        return []
    if why:
        return ids
    return ids + named_in(item, keys)


def has_word(b, words):
    return any(re.search(r'\b%s(?:e?s)?\b' % re.escape(w.lower()), b) for w in words)


WILD_RE = r'\bin[ -]the[ -]wild\b'


def drop_bare_wild(b, keys):
    """Lower-cased text with 'in the wild' blanked when nothing in it names an attack,
    an exploit or a flaw (scope.in_the_wild_needs). On 2026-10-30 Talos 'observed a new
    AI-integrated command-and-control (C2) framework in the wild', which named a tool and
    no flaw, and the phrase alone put it under Reported exploitation."""
    pat = keys.get('scope', {}).get('in_the_wild_needs')
    if pat and not re.search(pat, b):
        return re.sub(WILD_RE, lambda m: ' ' * len(m.group(0)), b)
    return b


def in_scope(item, keys):
    """Is this item about a vulnerability or its exploitation, keyed or not?

    The strong signals, plus the scope lists for coverage that names no flaw class:
    supply chain attacks ('Gheist uses stolen GitHub tokens', 'Hackers hijack Convertr
    analytics script'), exploitation reported in the wild, and exploit research
    ('Pwn2Own'). 'hijack' alone was a signal until 2026-10-30, when it let in GPU
    mining malware, phishing pages and an AI agent story. 'in the wild' counts only
    beside an attack, exploit or flaw word (drop_bare_wild).

    A post from a researcher's feed (feeds.json 'researcher') also counts when it links a
    GitHub repository or names a researcher signal (researcher_drop).
    """
    if looks_like_vuln(item, keys):
        return True
    if item.get('researcher') and researcher_drop(item, keys):
        return True
    s = keys.get('scope', {})
    b = drop_bare_wild(blob(item).lower(), keys)
    if any(has_word(b, s.get(k, [])) for k in ('exploitation_signals', 'research_signals')):
        return True
    # read as the Supply chain group reads it (lane_detail), so the gate and the page
    # agree: negations blanked, and a line break after the headline so a question in
    # the summary never blanks back into it
    t = (item['title'] if item.get('headline_only') else '%s\n%s' % (item['title'], item['summary'])).lower()
    for p in keys.get('lanes', {}).get('negation_patterns', []):
        t = re.sub(p, blank, t)
    return supply_spans(t, keys, flaw=names_flaw(item, keys)) is not None


# a repository path: GitHub's own first path parts (sponsors, orgs, settings...) are not
# an owner, so 'github.com/sponsors/x' is no drop (2026-11-12 code review)
GITHUB_REPO = re.compile(r'\bgithub\.com/(?!(?:sponsors|orgs|settings|topics|marketplace|features|login|about|apps|'
                         r'collections|explore|notifications|enterprise|pricing|security|site|search)/)'
                         r'[\w.-]+/[\w.-]+', re.I)


def researcher_drop(item, keys):
    """Does a researcher's post read as a drop: a GitHub repository link, or a word from
    keys.json scope.researcher_signals (PoC, exploit, LPE, EoP, privilege escalation,
    bypass)? MSNightmare2000's 2026-11-11 SignDrop post, 'Basically InstallerFileTakeOver
    but superior' and a GitHub link, named no flaw or exploit word, so the scope gate
    left it out (the analyst, 2026-11-12: researcher posts 'could be the start of
    stories'). Read only for feeds marked 'researcher'."""
    text = '%s\n%s' % (item['title'], item['summary'])
    if GITHUB_REPO.search(text):
        return True
    return has_word(text.lower(), keys.get('scope', {}).get('researcher_signals', []))


def names_flaw(item, keys):
    """Does the item's headline (a post's text, which has none) name a flaw? Read for
    the supply chain place rule only. The summary is left out: it often names the CVE
    a compromised package got, or the payload's 'remote code execution'."""
    head = (item['title'] or item.get('summary') or '').lower()
    return has_word(head, keys.get('scope', {}).get('supply_chain_flaw_words', []))


# A sentence: '.', '!' and '?' end one only before a space or the end, so
# 'anthropic.claude-code' and '2.1.313' in Microsoft's post stay inside theirs.
SENTENCE_RE = re.compile(r'(?:[^.!?\n]|[.!?](?!\s|$))+')


def supply_spans(b, keys, flaw):
    """[(start, end)] of the words in lower-cased text b that report a supply chain
    attack, or None. b has had the negation patterns blanked; the supply ones are
    blanked here.

    An attack phrase counts alone ('supply chain attack', 'trojanized'). A place
    ('GitHub repos', 'npm package') counts only beside an attack word ('Worm', 'stolen')
    in the same sentence, and only when the headline names no flaw: a GitHub Actions
    flaw that 'lets attackers steal tokens' describes what the flaw allows, not an
    attack. Both spans are returned then, so the page can quote both words.
    """
    s = keys.get('scope', {})
    for p in keys.get('lanes', {}).get('supply_negation_patterns', []):
        b = re.sub(p, blank, b)
    span = first_word(b, s.get('supply_chain_signals', []))
    if span:
        return [span]
    if flaw:
        return None
    for m in SENTENCE_RE.finditer(b):
        place = first_word(m.group(0), s.get('supply_chain_places', []))
        hit = place and first_word(m.group(0), s.get('supply_chain_attack_words', []))
        if hit:
            return sorted((m.start() + a, m.start() + z) for a, z in (place, hit))
    return None


def left_out_label(item, keys):
    """Why an item with no signal is off the page. A description, never a filter."""
    s = keys.get('scope', {})
    for label, pats in s.get('left_out_labels', {}).items():
        if label.startswith('_'):
            continue
        if any(re.search(p, item['title'], re.I) for p in pats):
            return label
    return s.get('left_out_default', 'no flaw or exploitation named')


# ------------------------------------------------------------------------ stories

def key_kind(k, keys):
    """'cve', 'id' (another advisory id), 'vendor' (a loose story key) or 'name'."""
    if k.startswith('vendor:'):
        return 'vendor'
    if CVE_RE.fullmatch(k):
        return 'cve'
    for label, pat in keys['advisory_id_patterns'].items():
        if not label.startswith('_') and re.fullmatch(pat, k, re.I):
            return 'id'
    return 'name'


def mention(item, term):
    """Where an item names a term as a whole word: 'title', 'summary' or None."""
    pat = r'\b%s\b' % re.escape(term)
    if re.search(pat, item['title'], re.I):
        return 'title'
    if not item.get('headline_only') and re.search(pat, item['summary'], re.I):
        return 'summary'
    return None


# A KEV product named only in the summary joins when the name is this long or has a
# space. 'PHP' in a summary pulled in Risky Business News on Belarusian state hackers
# and a Talos newsletter; 'Brotli' and 'Linux Kernel' in a summary are the flaw.
STRONG_TERM_LEN = 5


def strong_term(term):
    return len(term) >= STRONG_TERM_LEN or ' ' in term


# An outlet's write-up of a KEV listing names CISA or the catalog and comes within days.
CISA_WORDS = re.compile(r'\b(?:CISA|KEV|Known Exploited Vulnerabilities)\b')
KEV_NEWS_DAYS = 7


def kev_terms(kev, keys):
    """Product names a KEV entry can be recognised by in coverage that carries no id.

    'Commerce and Magento' splits in two, and a product that is an ordinary word on its
    own ('Kernel', 'Commerce') keeps its vendor: 'Linux Kernel', 'Adobe Commerce'. Text
    after a dash is a component, not a product name people write in headlines.
    """
    generic = {g.lower() for g in keys.get('generic_products', [])}
    out = []
    for part in re.split(r'\s+and\s+|,\s*', kev.get('product', '')):
        part = re.split(r'\s+[-–—]\s+', part)[0].strip()
        if not part:
            continue
        if part.lower() in generic or len(part) < 3:
            part = '%s %s' % (kev.get('vendor', ''), part)
        if part not in out:
            out.append(part)
    return out


# Packaging words CISA adds after a product name that headlines drop ('Expressway Series',
# 'GS1900 Series Switches', 'SMA1000 Appliances'). Words that are part of what the
# product is ('Server', 'Gateway', 'Manager') are not here: 'Media Server' cut to 'Media'
# names nothing, and the full catalog check of 2026-11-23 showed fragments like 'Plex
# Media' and 'Microsoft SQL' when they were. 'Samsung Mobile' (from 'Mobile Devices') is
# kept: headlines write it, and a short form joins in the headline only and never teaches.
SHORT_FORM_WORDS = frozenset('series software firmware appliance appliances device devices switch switches'.split())


def kev_short_terms(kev, keys):
    """The vendor-and-product forms a KEV entry's product is also written as in headlines,
    its trailing packaging words (SHORT_FORM_WORDS) cut: 'Cisco Expressway' for Cisco's
    'Expressway Series'. Matching only, never a story's terms or title.

    On 2026-11-23 SecurityWeek's 'SAP NetWeaver, Cisco Expressway Flaws Exploited in
    Attacks' joined the SAP story alone, because the Cisco story knew only 'Expressway
    Series'. The short form keeps the vendor in front, so a bare model number ('DGS-3130')
    never matches on its own. A cut that leaves only the vendor's name or a part of it, a
    cut left with only product form words, a piece of a listed product run that starts
    with 'and' or 'or' ('IOS, XR, and XE Software'), and a form ending in a bracket
    ('Cisco Adaptive Security Appliance (ASA)', which whole-word matching can never find)
    make none."""
    vendor = (kev.get('vendor') or '').strip()
    vl = vendor.lower()
    if not vendor:
        return []
    out = []
    for t in kev_terms(kev, keys):
        words = t.split()
        if not words or words[0].lower() in ('and', 'or'):
            continue
        while len(words) > 1 and words[-1].lower() in SHORT_FORM_WORDS:
            words.pop()
        bare = ' '.join(words)
        if bare == t or all(w.lower() in PRODUCT_FORM_WORDS for w in words):
            continue
        bl = bare.lower()
        # the vendor's own name, whole or in part ('Check Point' of 'Check Point Security Gateway')
        if vl.startswith(bl) or not re.search(r'\w$', bare):
            continue
        short = bare if bl.startswith(vl + ' ') else '%s %s' % (vendor, bare)
        if short not in out:
            out.append(short)
    return out


def short_in_title(item, short):
    """Does the headline name this short form, and not as the start of a longer product
    name? 'Cisco IOS' is in 'Hackers exploit Cisco IOS XE flaw' only as part of 'Cisco IOS
    XE', a different product: the next word is an edition or model designator (capitals
    or digits, such as 'XE', 'XR', '9000' or 'ASA'). 'Cisco Expressway Flaws' goes on."""
    m = re.search(r'\b%s\b' % re.escape(short), item['title'], re.I)
    if not m:
        return False
    rest = item['title'][m.end():]
    nxt = re.match(r'[\s\-–—/,(:&]+([\w.-]+)', rest)
    if nxt:
        w = nxt.group(1).strip('.-')
        if w.upper() in EDITION_WORDS:
            return False
        if w.upper() in NOT_EDITION_WORDS or re.fullmatch(r'CVE-\d{4}-\d+|\d+(\.\d+)+', w, re.I):
            return True
        if re.search(r'\d', w) or (len(w) >= 2 and w.isupper()):
            return False
        # 'Cisco Adaptive Security Device Manager' is another product: a word that names
        # a kind of product within the next two words continues the name
        two = re.findall(r'[A-Za-z]+', rest)[:2]
        if any(x.lower() in PRODUCT_CONTINUATION_WORDS for x in two):
            return False
    return True


# Capitalized words and digit forms that follow a product in a headline without naming an
# edition of it: 'Cisco Expressway RCE', 'Cisco IOS 0-day', 'Cisco Expressway SSH flaw'
# (short_in_title). A version number ('15.3') is not an edition either.
NOT_EDITION_WORDS = frozenset('RCE XSS SSRF CSRF IDOR LPE SQLI DOS DDOS POC KEV CISA API VPN UI CVE CVSS '
                              'ZERO-DAY 0-DAY 0DAY N-DAY SSH SSL TLS LDAP MFA DNS SMB RDP HTTP HTTPS SAML '
                              'SNMP SIP'.split())
# Editions written in any case after a family name ('Cisco IOS xe', 'IOS XRv'), and words
# naming a kind of product that carry a short form on into a longer product name
# ('Cisco Adaptive Security Device Manager', '... Virtual Appliance'); short_in_title.
EDITION_WORDS = frozenset('XE XR XRV NX-OS NXOS ASDM ASAV FTD FMC ISE'.split())
PRODUCT_CONTINUATION_WORDS = frozenset('manager virtual server servers gateway gateways platform center client '
                                       'cloud edge console'.split())


def listed_near(kev, day):
    """Was this KEV entry added from a day after `day` to KEV_NEWS_DAYS before it?"""
    added = parse_date(kev.get('date_added', ''))
    return bool(added) and timedelta(days=-1) <= day - added.date() <= timedelta(days=KEV_NEWS_DAYS)


# A headline counting flaws by the ten or more is a tally, research or a bulletin, not one
# flaw: '948 Kernel Flaws', '81 Firefox flaws, 948 Linux bugs', 'Over 200 Vulnerabilities'.
# Plural nouns only, and no digits inside an id, so 'Chrome 140 fixes zero-day' and
# 'CVE-2026-1234 flaws' are not tallies.
TALLY_RE = re.compile(r'(?<![\w.,-])(\d{1,3}(?:,\d{3})+|\d{2,})\+?\s+(?:[\w.-]+\s+){0,3}?'
                      r'(?:flaws|bugs|vulnerabilities|exploits|zero-days|CVEs)\b', re.I)


def tally(item):
    """Does the headline count flaws in the tens or more? Such an item joins no story on a
    KEV product name, as a bulletin with too many CVE ids carries no keys: OpenAI's GPT-6
    Cyber research ('AI Agents Got Root on Linux via 948 Kernel Flaws in OpenAI Research',
    summary 'Linux kernel') joined the Linux Kernel story on Nov 5, 6 and 7, carried its KEV
    listing onto research news and kept the story at Watch (shadow review, 2026-11-09).
    Ids and flaw names it prints still join."""
    return bool(TALLY_RE.search(item['title']))


def slug(k):
    return re.sub(r'[^a-z0-9]+', '-', k.lower()).strip('-') or 'story'


def item_day(item, now):
    return (item['published'] or now).strftime('%Y-%m-%d')


def register_view(register, keys):
    """(names, conflicts) from a names register for link_stories (names P4):
    - names: {lower case name: the learned entry, with 'name'} for every learned name no
      list entry names; a listed name follows its entry's rules;
    - conflicts: {lower case name: (name, the list's ids, the learned ids)} for a listed
      flaw name whose learned ids, named by two outlets or more, differ (spec S3.7):
      neither set is carried and the cards holding either say so. Code never picks one."""
    names, conflicts = {}, {}
    for name, e in sorted(((register or {}).get('learned') or {}).items()):
        le = name_entry(name, keys)
        if le is None:
            names[name.lower()] = dict(e, name=name)
            continue
        mine = {i.upper() for i in e.get('ids') or []}
        theirs = {i.upper() for i in le.get('ids') or []}
        # a conflict stops the list's own bind, so it too needs two outlets behind the
        # learned ids: one hostile item must not switch off an analyst's name
        if (le['kind'] != 'attack' and mine and theirs and mine != theirs
                and len(set(e.get('outlets') or [])) >= NAMES_CORROBORATE):
            conflicts[le['name'].lower()] = (le['name'], sorted(theirs), sorted(mine))
    return names, conflicts


def link_stories(items, keys, prior=None, now=None, register=None):
    """Link items into stories: one flaw or campaign each, with every key it carries.

    Returns (stories, unkeyed, left_out). Stories are those with at least one item in
    this run, newest activity first. Unkeyed holds in-scope items that matched nothing,
    the keys.json maintenance queue. Left out holds everything else, each with the
    reason in 'why'. Nothing is dropped.

    How items join, strongest first:

      keys      a CVE, advisory id or flaw name the story already holds. Names include
                coined ones (PHP2Shell) and quoted ones a second headline repeats. A CVE
                read from the article text (article_ids, saved in the run's inputs)
                counts when the feed text names none.
      product   the product of a KEV entry the story holds, named in the headline or
                summary: 'Microsoft releases .NET fixes for Google Brotli bug'. A short
                name like 'PHP' counts only in the headline.
      loose     vendor and product only, for items with no key and no product match.
                Vendor alone never opens a story: one run's Cisco coverage was three
                different flaws. Those items go to unkeyed. The one exception joins:
                a vendor listed with no products (TeamViewer) is its own product, so
                its headline joins the single story this run that is that vendor's.
                A keyed story saves the pair its own items name, so a later day's
                headline joins it too.
      kev-vendor  a write-up of a KEV listing that names CISA and the vendor (kev_story).
      vendor    an item naming one vendor and reporting attacks or probing, beside the
                one attacked story that vendor has (vendor_story, since 2026-11-09).

    A headline that counts flaws by the ten or more (tally) joins on ids and names only,
    never on a product or vendor name.

    A story learns a new key only from an item that resolves to exactly one story.
    That is how PHP2Shell became a key of the PHP KEV story (The Hacker News named it
    beside both CVEs) and how the Brotli story learned Node2Shell, before the names
    seed of 2026-11-25 listed both with their ids: a listed name with ids is now bound
    to the story holding them (bind), and an item teaches only what the list allows
    (teachable, guarded). An item that resolves
    to two stories is listed under both and teaches neither: The Hacker News's 'Adobe
    Commerce PolyShell attacks ... as Brotli exploit traffic emerges' carries Brotli's
    CVE and names PolyShell, and a one-name-one-CVE rule would have made PolyShell an
    alias of Brotli. Stories never merge with each other, so learning runs after each
    story opens, not only once they all have: otherwise an item with the name alone
    opens a second story for the flaw before the item naming it beside the id is read.

    KEV entries with the same vendor, product and date added open one story: CISA added
    both PHP2Shell CVEs on 2026-10-26.

    Items are processed in date order, so the result does not depend on feed order.

    register, since names P4, is the names register the run starts from
    (starting_register). Its learned names are known on first sight even after their
    story has gone: a coined one as before, a quoted one only as written, in a headline,
    against the ids and vendors its entry stores. A learned flaw name with ids is taught
    and bound under the listed names' rules (teachable, bind). A name an item prints
    while it sits on two stories, held by neither, is recorded on each as 'sighted'
    (names_state makes it an unbound sighting); a listed name whose learned ids differ is
    a conflict, noted on the cards holding either set ('name_conflicts').
    """
    now = now or datetime.now(timezone.utc)
    stories, kmap = {}, {}
    reg_names, reg_conflicts = register_view(register, keys)
    # learned flaw names with ids that two different outlets have named: taught and bound
    # like listed flaw names (plan P4). One outlet's name is recorded and shown but never
    # binds or is taught by itself (the analyst's call after the P4 security re-review,
    # H1: one hostile 'OwlShell: Acme Router CVE-2026-50000' titled that CVE's card for
    # good once its story had gone).
    reg_flaws = {n: e for n, e in reg_names.items() if e.get('kind') != 'attack' and e.get('ids')
                 and len(set(e.get('outlets') or [])) >= NAMES_CORROBORATE}

    def register(s, k):
        if k.lower() not in kmap:
            kmap[k.lower()] = s
        if k not in s['keys']:
            s['keys'].append(k)

    def new_story(first_key, rec=None):
        base = sid = slug(first_key)
        n = 2
        while sid in stories:
            sid = '%s-%d' % (base, n)
            n += 1
        rec = rec or {}
        s = {'id': sid, 'keys': [], 'terms': list(rec.get('terms', [])), 'kev': list(rec.get('kev', [])),
             'exploited_by': dict(rec.get('exploited_by', {})), 'supply_by': dict(rec.get('supply_by', {})),
             'learned': [], 'learned_before': list(rec.get('learned', [])), 'entries': [], 'bound': [],
             'is_new': not rec, 'first_seen': rec.get('first_seen'), 'seen': dict(rec.get('seen', {})),
             'last_seen': rec.get('last_seen')}
        if rec.get('first_post'):
            # the researcher post first_posts found the day the story opened stays with it
            s['first_post'] = dict(rec['first_post'])
        stories[sid] = s
        return s

    # The rules for listed names (approved by the analyst on 2026-11-25, after the second
    # review round of P2). A listed flaw name is an entry of
    # kind flaw or technique with ids; a listed id is one such an entry lists; a coined
    # name is any other name, or a listed name with no ids, and works as before P2.
    # 'Holds' always means the story's keys.
    listed_ids = {}
    for e in name_entries(keys):
        if e['kind'] != 'attack':
            for i in e.get('ids') or []:
                listed_ids.setdefault(i.upper(), []).append(e)

    def entry_of(k):
        return name_entry(k, keys) if key_kind(k, keys) == 'name' else None

    def is_id(k):
        return key_kind(k, keys) in ('cve', 'id')

    def listed_flaw(e):
        return bool(e and e['kind'] != 'attack' and e.get('ids'))

    idle = now - timedelta(days=STORY_IDLE_DAYS)
    orphan_kev = []  # (KEV record, the story it was dropped from, its learned records)
    for sid, rec in sorted((prior or {}).items()):
        last = parse_date(rec.get('last_seen', ''))
        if last is None or last < idle:
            continue
        s = new_story(sid, rec)
        # A name the list bound on an earlier day is not carried over: bind() gives it
        # back this run while the list still supports it, so a corrected or removed entry
        # takes effect at once (code review of P2: a saved name outlived its entry).
        bound = {b.lower() for b in rec.get('bound', [])}
        held = [k for k in rec.get('keys', []) if k.lower() not in bound]
        # Keys learned by a route the rules forbid are left out too, with their learned
        # records and KEV listings, so the next item carrying one opens its own story.
        drop = stray_learned(held, rec.get('learned', []), keys)
        for k in held:
            if k.lower() not in drop:
                register(s, k)
        if drop:
            s['learned_before'] = [l for l in s['learned_before'] if l.get('key', '').lower() not in drop]
        # A dropped CVE's KEV listing goes with it to the story that takes the CVE this run
        # (after linking, below), and the product terms only that listing gave go too:
        # Check Point CVE-2026-123039's listing gave the PHP2Shell story 'Multiple
        # Products' (code recheck M1 of 90a7356). So does a listing whose CVE the story
        # does not hold: a listing only ever sits on the story holding its CVE, so this is
        # one saved parked on an earlier day, which must stay parked even after a names
        # list edit stops the drop (code recheck of the first-run follow-up, 2026-11-29).
        have = {k.lower() for k in s['keys']}
        gone = [x for x in s['kev'] if x.get('cve', '').lower() in drop or x.get('cve', '').lower() not in have]
        if gone:
            s['kev'] = [x for x in s['kev'] if x not in gone]
            still = {t for x in s['kev'] for t in kev_terms(x, keys)}
            s['terms'] = [t for t in s['terms']
                          if t in still or not any(t in kev_terms(x, keys) for x in gone)]
            for x in gone:
                # the learned record travels with the listing only when the drop took it
                # off the story; one the drop left stays where it is, never doubled
                cve = x.get('cve', '').lower()
                orphan_kev.append((x, s, [l for l in rec.get('learned', [])
                                          if cve in drop and l.get('key', '').lower() == cve]))

    # scope: keyed items always stay; unkeyed ones need a signal
    scoped, left_out, unsignaled, ik = [], [], [], {}
    for it in items:
        ks = item_keys(it, keys)
        if not ks:
            why = noise_reason(it, keys)
            if why:
                left_out.append(dict(it, why=why))
                continue
            if not in_scope(it, keys):
                unsignaled.append(it)
                continue
        ik[id(it)] = ks
        scoped.append(it)
    far = datetime.max.replace(tzinfo=timezone.utc)
    order = sorted(scoped, key=lambda i: (i['published'] or far, i['source'], i['title'], i['link']))

    def add_key(it, k):
        if k.lower() not in {x.lower() for x in ik[id(it)]}:
            ik[id(it)].append(k)

    # Quoted names, once a second headline repeats them, and names stories already hold.
    # A listed name is keyed by item_keys under its entry's rules, so a quote adds
    # nothing to it: before 2026-11-25 a quoted 'Terrapin' keyed 'a terrapin of a bug'
    # and a quoted variant opened a second story. The phrase must look like a name, and
    # it never joins items whose ids differ: one headline quoting "Vulnerability" once
    # merged two unrelated CVEs' stories (security review, 2026-11-25).
    #
    # Since names P3 a quoted phrase (name_caught 'quoted': listed nowhere and no coined
    # shape, such as 'SSHole' or 'Silent Train' before it was listed) is held to tighter
    # rules than other names, both one quoted this run and one a saved story holds, since
    # it is the one kind of name a headline can make up (P1 security recheck, routes 1 to
    # 3, closed in P3 by the user's choice): it keys an item only where the headline names
    # it (in any case: ISC wrote 'Sshole' beside SecurityWeek's quoted 'SSHole' on Nov 9),
    # never a summary; an item carrying ids only when one of them is the
    # phrase's own (held by the headlines that made it a key, or the saved story holding
    # it); and an item with no id that names a vendor or product in its headline only when
    # the phrase's own items name it too. Headlines that made it a key must not name
    # different vendors, as they must not carry different ids. A weekly column quoting
    # "Zero Day" had put a Fortinet CVE, an Ivanti CVE named in a summary and id-less
    # Ivanti and SonicWall headlines on one story, and a saved phrase did the same every
    # run for 30 days.
    vendors = {v.lower() for v in keys['vendors'] if not v.startswith('_')}
    phrases = {m.group(1) for it in order for m in QUOTED.finditer(it['title'])}

    def ids_of(it):
        return {k.upper() for k in ik.get(id(it)) or () if key_kind(k, keys) in ('cve', 'id')}

    def vendors_of(it):
        """The vendor and product an item's headline names, lower case, as vendor_key
        reads it ('cisco ios xe'), the vendors alone only when it finds none: the bare
        vendor would let a Cisco IOS XE headline meet a Cisco ISE story (P3 security
        review, M3)."""
        out = {k[len('vendor:'):].lower() for k in ik.get(id(it)) or () if key_kind(k, keys) == 'vendor'}
        vk = vendor_key(it, keys)
        if vk:
            return out | {vk.lower()}
        return out | {v.lower() for v in vendors_in(it, keys)}

    def meets(a, b):
        """Do two sets of vendor names share one, 'fortinet' meeting 'fortinet fortiweb'?"""
        return any(x == y or x.startswith(y + ' ') or y.startswith(x + ' ') for x in a for y in b)
    phrase_ctx = {}  # a quoted phrase, lower case, to (the ids, the vendor names) its own items hold

    def phrase_add(p, ids=(), vend=()):
        have = phrase_ctx.setdefault(p.lower(), (set(), set()))
        have[0].update(ids)
        have[1].update(vend)
    phrase_home = {}  # a quoted phrase a saved story holds, lower case, to that story
    for s in stories.values():
        for k in s['keys']:
            if key_kind(k, keys) == 'name' and name_caught(k, keys) == 'quoted':
                phrase_home.setdefault(k.lower(), (k, s))
                phrase_add(k, {x.upper() for x in s['keys'] if key_kind(x, keys) in ('cve', 'id')},
                           story_vendors(s['keys'], s['kev'], s['terms']))
    # A quoted register name whose story has gone keys only as written, in a headline,
    # against the ids and vendors its entry stores (P4 item (1), the analyst's call,
    # 2026-12-01), and a headline with no id only on a stored vendor (names_it).
    reg_exact = set()
    for low, e in reg_names.items():
        if low in kmap or name_caught(e['name'], keys) != 'quoted':
            continue
        reg_exact.add(low)
        phrase_add(e['name'], {i.upper() for i in e.get('ids') or []}, set(e.get('vendors') or []))
    # a phrase a saved story holds is not made a key again here: quoted anew, it keys
    # only what names_it allows against the saved story's own ids and vendors (P3
    # security review, H1: one fresh quote put an Ivanti CVE on a saved Fortinet story)
    saved_phrases = set(phrase_ctx)
    # a quoted phrase that is only a flaw or attack term ('Zero Day', 'SQL Injection') is
    # no name: ordinary headlines print those words unquoted, so one hostile quote met
    # the two-outlet count beside them (P4 security recheck R2)
    phrase_scope = keys.get('scope') or {}
    # (plurals too, as has_word reads them: 'Zero Days', code recheck T2)
    term_re = re.compile(r'(?:%s)(?:e?s)?' % '|'.join(sorted(
        re.escape(w.lower().replace('-', ' ')) for w in phrase_scope.get('supply_chain_flaw_words', [])
        + phrase_scope.get('supply_chain_attack_words', []))))
    for p in sorted(phrases):
        if len(p) < 4 or p.lower() in vendors or not QUOTED_NAME_SHAPE.search(p) or name_entry(p, keys) \
                or p.lower() in saved_phrases or term_re.fullmatch(p.lower().replace('-', ' ')):
            continue
        hits = [it for it in order if name_in(it, p, keys) == 'title']
        if any(not a & b for a, b in itertools.combinations([s for s in map(ids_of, hits) if s], 2)):
            continue
        if any(not meets(a, b) for a, b in itertools.combinations([s for s in map(vendors_of, hits) if s], 2)):
            continue
        # two headlines from two different outlets (P4 security re-review H2: two quoted
        # headlines from one outlet made 'Silent Owl' a key and froze it to a CVE)
        if len({it['source'] for it in hits}) >= 2:
            for it in hits:
                add_key(it, p)
                phrase_add(p, ids_of(it), vendors_of(it))

    # The hand-off (P4 item (2), the analyst's call, 2026-12-01): a saved story a quoted
    # phrase opened with no id takes a CVE once two different outlets print the phrase in
    # a headline beside that same id, and only one id is paired so. One headline alone
    # still opens the id's own story: one made-up headline must not hand a phrase story
    # another flaw's id. guarded lets the phrase teach that id and nothing else.
    # Since the P4 security re-review (H2) the phrase story must name a vendor or product
    # of its own, which the headlines must meet, and the register must not hold the
    # phrase with ids already: 'Zero Day', quoted by one outlet with no vendor, took
    # the next CVE two outlets printed beside those words, and then another.
    handoff = {}
    for low, (p, s) in sorted(phrase_home.items()):
        if phrase_ctx[low][0] or not phrase_ctx[low][1] or (reg_names.get(low) or {}).get('ids'):
            continue
        pairs = {}
        for it in order:
            mine = ids_of(it)
            if not mine or name_in(it, p, keys) != 'title':
                continue
            if not meets(vendors_of(it), phrase_ctx[low][1]):
                continue
            for i in mine:
                pairs.setdefault(i, set()).add(it['source'])
        two = sorted(i for i, src in pairs.items() if len(src) >= 2)
        # never an id another story already holds: stories never merge, and the paired
        # items would sit on both (code review of P4, F6)
        if len(two) == 1 and two[0].lower() not in kmap:
            handoff[low] = set(two)
            phrase_add(p, two)

    def names_it(it, k):
        """Does item it name known name k, for the known-names pass below? By name_in,
        and for a quoted phrase only under the rules above (as written for a register
        name whose story has gone)."""
        if name_caught(k, keys) != 'quoted':
            return bool(name_in(it, k, keys))
        if name_in(it, k, keys, exact=k.lower() in reg_exact) != 'title':
            return False
        ids, vend = phrase_ctx.get(k.lower(), (set(), set()))
        mine = ids_of(it)
        if mine:
            return bool(mine & ids)
        theirs = vendors_of(it)
        if k.lower() in reg_exact:
            # a register name whose story has gone keys a headline with no id only when
            # it names a vendor the entry stores (the analyst's call on the P4 security
            # re-review, M1: an expired 'Zero Day' with none keyed 'Zero Day Brokers Raise
            # Prices For Mobile Exploits'); an entry storing no vendor keys none of them
            return bool(theirs and vend and meets(theirs, vend))
        return not theirs or meets(theirs, vend)
    # Any name seen anywhere this run, or held by a saved story, keys every item that
    # mentions it (a quoted phrase, under the rules above). The coined-name pattern wants
    # a capital, so ISC's '(Reliable)? php2shell exploitability' would otherwise stay
    # unkeyed. A listed name or variant keys under its entry's name.
    known = {k for ks in ik.values() for k in ks if key_kind(k, keys) == 'name'}
    known |= {k for s in stories.values() for k in s['keys'] if key_kind(k, keys) == 'name'}
    # and since names P4 every learned name in the register, whose story may have gone
    known |= {e['name'] for e in reg_names.values() if key_kind(e['name'], keys) == 'name'}
    known = {(name_entry(k, keys) or {}).get('name', k) for k in known}
    # A known name is an exact key, so it keeps an item the signal check left out:
    # '(Reliable)? php2shell exploitability' names no flaw class but is PHP2Shell coverage.
    # Matched by name_in, so a case: exact name keys only as written and 'Citrix Bleed'
    # never keys 'Citrix Bleed 2' (spec S1.9; before 2026-11-25 any case of any name).
    for it in unsignaled:
        if any(names_it(it, k) for k in known):
            ik[id(it)] = []
            order.append(it)
        else:
            left_out.append(dict(it, why=left_out_label(it, keys)))
    order.sort(key=lambda i: (i['published'] or far, i['source'], i['title'], i['link']))
    for it in order:
        if not it.get('kev'):
            for k in sorted(known):
                if names_it(it, k):
                    add_key(it, k)

    def listed_held(s):
        """Does story s hold a listed flaw name, or a listed id the bind may name it by?
        A saved story comes back without its bound name, and KEV grouping runs before
        the first bind, so the id counts too (self-review of the third round: a same-day
        kernel listing joined the saved CVE-2026-46300 story, bound Fragnesia after)."""
        return any(((entry_of(k) or {}).get('ids') and entry_of(k)['kind'] != 'attack')
                   or (is_id(k) and k.upper() in listed_ids) for k in s['keys'])

    def reg_held_ids(s):
        """The ids of the learned flaw names (reg_flaws) story s holds, in upper case."""
        return {i.upper() for k in s['keys'] if k.lower() in reg_flaws for i in reg_flaws[k.lower()]['ids']}

    def own_ids(s):
        """The ids of the listed flaw names story s holds, or is tied to by one of their
        ids, in upper case: what a product join may still teach it. 'Linux Kernel
        CVE-2026-43500 exploited' belongs with Dirty Frag's CVE-2026-43284 story (code
        recheck L2 of 90a7356)."""
        out = set()
        for k in s['keys']:
            ents = [entry_of(k)] if listed_flaw(entry_of(k)) else listed_ids.get(k.upper(), []) if is_id(k) else []
            for e in ents:
                out |= {i.upper() for i in e['ids']}
        return out

    # KEV entries seed stories; same vendor, product and date added is one story, and
    # since names P2 also the same listed flaw name, or none. CISA adds several Windows
    # or kernel CVEs on one day, and a group holding Fragnesia's CVE beside another
    # kernel CVE was bound Fragnesia and titled so (code recheck N1, the analyst's
    # choice: split the groups). A group of CVEs no name lists never joins a story
    # holding a listed flaw name: those of its CVEs such a story holds stay there.
    groups = {}
    for it in order:
        if it.get('kev'):
            k = it['kev']
            listed = ', '.join(sorted(e['name'] for e in listed_ids.get(k['cve'].upper(), [])))
            groups.setdefault((k['vendor'].lower(), k['product'].lower(), k['date_added'], listed), []).append(k)
    for g in sorted(groups):
        entries = groups[g]
        cves = sorted({k['cve'] for k in entries})

        def joins(s):
            return bool(g[3]) or not listed_held(s)
        mine = [c for c in cves if c.lower() not in kmap or joins(kmap[c.lower()])]
        if mine:
            s = next((kmap[c.lower()] for c in mine if c.lower() in kmap), None) or new_story(mine[0])
            for c in mine:
                register(s, c)
            for t in kev_terms(entries[0], keys):
                if t not in s['terms']:
                    s['terms'].append(t)
        for k in entries:
            home = s if k['cve'] in mine else kmap[k['cve'].lower()]
            if k['cve'] not in {x['cve'] for x in home['kev']}:
                home['kev'].append(k)

    def cands(it):
        found = {}
        for k in ik[id(it)]:
            s = kmap.get(k.lower())
            if s and s['id'] not in found:
                found[s['id']] = ('key', k)
        if not it.get('kev') and not tally(it):
            day = (it['published'] or now).date()
            for sid in sorted(stories):
                if sid in found:
                    continue
                for t in stories[sid]['terms']:
                    where = mention(it, t)
                    if where == 'title' or (where == 'summary' and strong_term(t)):
                        found[sid] = ('product', t)
                        break
                else:
                    # then the vendor-and-product short forms of its KEV products ('Cisco
                    # Expressway' for 'Expressway Series', kev_short_terms): in the headline
                    # only, for an entry listed within the KEV write-up window (listed_near),
                    # and never where the headline goes on to a longer product name
                    # ('Cisco IOS XE' is not 'Cisco IOS'). A short-form join never teaches
                    # the story the item's other keys (learn_pass): reviewers showed
                    # roundup headlines carrying their own CVE into the KEV story for good.
                    for k in stories[sid]['kev']:
                        if not listed_near(k, day):
                            continue
                        t = next((x for x in kev_short_terms(k, keys)
                                  if x not in stories[sid]['terms'] and short_in_title(it, x)), None)
                        if t:
                            found[sid] = ('product', t, 'short')
                            break
        # P3 (security recheck M1 and M2; the analyst's choice: open its own story): a
        # story holding a listed flaw name is joined by a product term or a coined name
        # only by an item carrying none of the ids or one the story holds. 'Linux Kernel
        # CVE-2026-55555 exploited' joined the Fragnesia story by its KEV term and put
        # that CVE's coverage under 'Known as Fragnesia'; now it opens CVE-2026-55555's
        # own story. A listed name's join stays (guarded decides what it teaches).
        # A story holding a learned name the register lets bind (bound to it or its own
        # story) is not filtered here: its product joins stay
        # (the CISA KEV roundup naming OpenSSH is SSHole coverage) and learn_pass lets
        # them teach only that name's ids (P4 security re-review H1, narrowed after the
        # replay from Nov 2).
        ids = {k.upper() for k in ik[id(it)] if is_id(k)}
        if ids:
            for sid, via in list(found.items()):
                s = stories[sid]
                if not listed_held(s) or ids & {k.upper() for k in s['keys']} or ids <= own_ids(s):
                    continue
                named = [k for k in ik[id(it)] if kmap.get(k.lower()) is s and (entry_of(k) or {}).get('ids')]
                if not named:
                    del found[sid]
        # P4 item (7), the analyst's call (2026-12-01): an item whose headline prints a
        # coined name a story holding a listed flaw name does not hold, joined to it by a
        # product term alone, opens the name's own story instead. The Hacker News's Dec 1
        # 'USB2Shell Linux Kernel Flaw Lets Malicious USB Devices Gain Root Access' joined
        # the Fragnesia story on 'Linux Kernel'; a product join teaches a named story
        # nothing, so USB2Shell went unrecorded and its summary sat under 'Known as
        # Fragnesia'. The same rule P3 gave an item carrying another flaw's id.
        coined = [k for k in ik[id(it)] if key_kind(k, keys) == 'name' and name_caught(k, keys) == 'coined'
                  and name_in(it, k, keys) == 'title']
        if coined:
            for sid, via in list(found.items()):
                s = stories[sid]
                held = {x.lower() for x in s['keys']}
                if via[0] == 'product' and listed_held(s) and any(k.lower() not in held for k in coined):
                    del found[sid]
        return found

    def learn():
        # Keys first, products second, so a name is credited to the item that printed
        # it beside an id whenever one exists. That is the stronger evidence. But an
        # item that names a second story's product still counts as resolving to two
        # stories, and teaches neither.
        # A name bound after the passes can teach in turn, so the two repeat until
        # neither changes anything (code review of P2: one more headline flipped which
        # story an id joined). The bind also runs first, so a story that has just opened
        # holds its listed name before any item is read against it: otherwise
        # 'RootShell flaw CVE-2026-77701' taught that CVE to the new CVE-2026-46300 story
        # in the same pass that came before the bind (third review round).
        bind()
        while True:
            for products in (False, True):
                changed = True
                while changed:
                    changed = learn_pass(products)
            if not bind():
                return

    def holders(e):
        """The stories holding any of a listed name's ids."""
        want = {i.upper() for i in e['ids']}
        return [s for s in stories.values() if want & {x.upper() for x in s['keys']}]

    def teachable(s, k):
        """May story s learn key k from an item? Outside items must never put a listed
        name on another flaw's story (spec S3.5, S4.5 and S4.6; the rules page):
        - a listed attack name, never: an attack spans flaws, so the item's story is not
          its story;
        - a listed flaw name, only when s holds one of its ids and no other story holds
          any. Before 2026-11-25 'Citrix Bleed returns? NetScaler CVE-2026-7006 exploited'
          taught Citrix Bleed to that CVE; 'all of its ids' split Dirty Frag when an item
          named it beside one;
        - a listed id, only when s holds its name or another of its ids, so 'Attacks hit
          CVE-2023-4966 and CVE-2026-7777' cannot give an unrelated story Citrix Bleed's
          id and, through the bind, its name."""
        held = {x.upper() for x in s['keys']}
        e = entry_of(k)
        if e is None and k.lower() in reg_flaws:
            # a learned flaw name with ids, under the listed flaw name's rule (plan P4)
            # (not onto a story tied to a listed flaw name, as in bind)
            r = reg_flaws[k.lower()]
            return bool(held & {i.upper() for i in r['ids']}) and holders(r) == [s] and not listed_held(s)
        if e is not None:
            if e['kind'] == 'attack':
                return False
            if not e.get('ids'):
                return True
            return bool(held & {i.upper() for i in e['ids']}) and holders(e) == [s]
        for e in listed_ids.get(k.upper(), []):
            if e['name'].upper() not in held and not any(i.upper() in held for i in e['ids']
                                                         if i.upper() != k.upper()):
                return False
        return True

    def guarded(it, sid):
        """What an item joined to story sid by listed names alone may teach it: the ids
        those names list (none for an attack name), or None when another of its keys
        joined it. 'New Linux CVE-2026-55555 disclosed weeks after Fragnesia' joins the
        Fragnesia story by the name and must not teach it the new CVE (spec S4.6)."""
        hits = [k for k in ik[id(it)] if kmap.get(k.lower()) is stories[sid]]
        if not hits or any(is_id(k) for k in hits):
            return None
        if all(key_kind(k, keys) == 'name' and name_caught(k, keys) == 'quoted' for k in hits):
            # joined by quoted phrases alone: they may name it, never teach it (P3
            # security review, M3: 'Zero day in Acme routers exploited, dubbed AcmeBleed'
            # taught a saved Fortinet story holding 'Zero Day' the name AcmeBleed), except
            # the id two outlets paired with a phrase that had none (the hand-off, P4)
            return {i for k in hits for i in handoff.get(k.lower(), ())}
        # a learned flaw name the register lets bind counts as a listed one (P4 security
        # re-review H1): it may teach only its own frozen ids
        ents = [entry_of(k) or reg_flaws.get(k.lower()) for k in hits]
        listed = [e for e in ents if e and (e['kind'] == 'attack' or e.get('ids'))]
        if not listed:
            return None
        # a coined name joining beside a listed one adds nothing it may teach: 'Pipe2Shell
        # CVE-2026-55501, weeks after Fragnesia', on a story that learned Pipe2Shell,
        # taught it the CVE (third review round)
        return {i.upper() for e in listed if e['kind'] != 'attack' for i in e['ids']}

    def learn_pass(products):
        changed = False
        for it in order:
            c = cands(it)
            if len(c) != 1:
                continue
            sid, via = next(iter(c.items()))
            if (via[0] != 'key' and not products) or via[2:] == ('short',):
                continue
            allowed = guarded(it, sid) if via[0] == 'key' else None
            if via[0] == 'product' and listed_held(stories[sid]):
                # a product join teaches a named story nothing (the analyst's choice, third
                # round): 'Linux Kernel RootShell exploit released' taught Fragnesia's story
                # RootShell, which then titled the card on days nothing named Fragnesia.
                # Only the ids of the listed names it holds, which the cands filter let in.
                allowed = own_ids(stories[sid])
            elif via[0] == 'product' and reg_held_ids(stories[sid]):
                # a story holding a learned name the register lets bind (bound to it or
                # its own), likewise: the learned names' own ids
                # (P4 security re-review H1: a product join must not teach it a foreign id)
                allowed = reg_held_ids(stories[sid])
            # ids before names, so a name and its ids printed together teach together
            for k in sorted(ik[id(it)], key=lambda k: key_kind(k, keys) == 'name'):
                if k.lower() in kmap or not teachable(stories[sid], k):
                    continue
                if allowed is not None:
                    # joined by listed names alone: their ids, and listed flaw names
                    # (which teachable has checked); never a coined name or another id
                    # (code recheck H2b: 'Pipe2Shell (CVE-2026-55555) weeks after
                    # Fragnesia' taught Pipe2Shell, which then taught the CVE)
                    e = entry_of(k)
                    if not (k.upper() in allowed or (allowed and e is not None and e.get('ids'))):
                        continue
                register(stories[sid], k)
                stories[sid]['learned'].append({
                    'key': k, 'source': it['source'], 'date': item_day(it, now),
                    'title': it['title'], 'via': via[0], 'match': via[1]})
                changed = True
        return changed

    def bind():
        # A listed flaw name belongs to the one story holding any of its ids, whether or
        # not an item names it today: Bugatu titled Fragnesia's story Linux Kernel, and no
        # item on Nov 25 printed the name (spec S3.5). Any, not all (the rules page): with
        # all, 'Dirty Frag attacks spread' beside 'CVE-2026-43284 exploited' opened a
        # name-only story. An attack name is never bound. A name some story already holds
        # stays where it is. The story records it in 'bound', so the saved state never
        # carries it past a change to the list. Returns whether it bound any.
        # Since names P4 a learned flaw name with ids binds the same way, after the list's,
        # unless it conflicts with a list entry (register_view leaves those out), and
        # never onto a story tied to a listed flaw name: the analyst's name wins, and a
        # learned name frozen with a listed id would otherwise sit beside it and change
        # the card's title (self-review of P4).
        changed = False
        for e in name_entries(keys) + [reg_flaws[n] for n in sorted(reg_flaws)]:
            if e['kind'] == 'attack' or not e.get('ids') or e['name'].lower() in kmap:
                continue
            if e['name'].lower() in reg_conflicts:
                # a listed name whose learned ids differ binds by neither set (spec S3.7;
                # code review of P4, F2: the list's set still bound and titled the card)
                continue
            homes = holders(e)
            if len(homes) == 1 and e['name'].lower() in reg_flaws and listed_held(homes[0]):
                continue
            if len(homes) == 1:
                register(homes[0], e['name'])
                homes[0]['bound'].append(e['name'])
                changed = True
        return changed

    def open_story(ks):
        """Open stories for an item's keys no story holds, by the rules page:
        - one coined name: its story takes the keys except listed ids, and each listed id
          opens its own, which the bind names ('GateBleed: CVE-2023-4966 and
          CVE-2026-7777' no longer gives GateBleed Citrix Bleed's id);
        - one listed flaw name: its story takes its own ids and the item's other keys
          that are no id, and each foreign id opens its own; printed only beside foreign
          ids, the name is not registered at all, so 'Citrix Bleed returns:
          CVE-2026-7777' leaves no name-only story holding the name from its real one;
        - one listed attack name: a story of the name alone, and each id its own;
        - no name, or two or more: each key its own story, as before, except a listed
          flaw name on an item carrying ids, which waits for the bind."""
        ks = [k for k in ks if k.lower() not in kmap]
        names = [k for k in ks if key_kind(k, keys) == 'name']
        rest = list(ks)
        if len(names) == 1:
            # a learned flaw name the register lets bind opens as a listed one, as guarded
            # treats it (P4 code recheck N1: 'Alpha2Shell, Beta2Shell and CVE-2026-70003'
            # opened a Beta2Shell story holding CVE-2026-70003)
            n = names[0]
            e = entry_of(n) or reg_flaws.get(n.lower())
            if e is None or not (e['kind'] == 'attack' or e.get('ids')):
                take = [k for k in ks if not (is_id(k) and k.upper() in listed_ids)]
            elif e['kind'] == 'attack':
                take = [n]
            else:
                own = {i.upper() for i in e['ids']}
                carried = [k for k in ks if is_id(k)]
                if carried and not any(k.upper() in own for k in carried):
                    take = []
                    rest = [k for k in ks if k != n]
                else:
                    take = [k for k in ks if not is_id(k) or k.upper() in own]
            if take:
                s = new_story(n)
                for k in [n] + take:
                    register(s, k)
                rest = [k for k in rest if k not in take and k != n]
        elif any(is_id(k) for k in ks):
            # a learned flaw name the register lets bind waits for the bind too (P4 code
            # recheck T1: two of them beside a foreign CVE each opened a name-only story)
            def waits(k):
                e = entry_of(k) or reg_flaws.get(k.lower()) or {}
                return bool(e.get('ids')) and e.get('kind') != 'attack'
            rest = [k for k in ks if not waits(k)]
        for k in rest:
            if k.lower() not in kmap:
                register(new_story(k), k)

    bind()
    # A saved key that is now a listed variant: its story also takes the entry's name,
    # since named_in keys an item by that name and would open a second story. After the
    # first bind, so a story keyed by a variant never takes a name ahead of the story
    # holding its ids (code recheck L1), and only when no story holds the name already
    # and the story may hold it: an attack name only on a story holding no id (P1), and
    # a listed flaw name only when no other story holds any of its ids (recheck N2).
    def variant_ok(s, e):
        if e['kind'] == 'attack':
            return not any(is_id(x) for x in s['keys'])
        return not e.get('ids') or all(h is s for h in holders(e))
    for s in sorted(stories.values(), key=lambda s: s['id']):
        for k in list(s['keys']):
            e = entry_of(k)
            if e and e['name'].lower() != k.lower() and e['name'].lower() not in kmap and variant_ok(s, e):
                register(s, e['name'])
    learn()
    # Items no story claims open their own (open_story). Items carrying an id open first
    # and items carrying names only after them, each group in date order, so 'Dirty Frag
    # attacks spread' read before 'CVE-2026-43284 exploited' no longer opens a name-only
    # story that keeps the name from the CVE's (the rules page).
    for it in [i for i in order if any(is_id(k) for k in ik[id(i)])] + \
              [i for i in order if not any(is_id(k) for k in ik[id(i)])]:
        ks = ik[id(it)]
        if not ks:
            continue
        c = cands(it)
        # a short-form join alone claims no item that has keys of its own: it opens its
        # own story and also sits on the KEV story, since the short form never teaches
        claims = [sid for sid, v in c.items() if v[2:] != ('short',)]
        if claims:
            # joined only by listed names that may not teach it its other keys: those
            # open their own stories, and the item sits on each (spec S4.6)
            if not all(c[sid][0] == 'key' and guarded(it, sid) is not None for sid in claims):
                continue
        open_story(ks)
        # Learn before the next item opens a story. On 2026-11-18 The Hacker News opened
        # CVE-2026-114938 with the id alone, Rapid7 named it beside Java4Shell, and
        # BleepingComputer's 'Critical Java4Shell flaw' (name only) came next. Without
        # this, BleepingComputer opened a Java4Shell story before Rapid7 taught the name
        # to the CVE's, and every later item naming both sat in both stories.
        learn()
    learn()

    loose_pool = []
    for it in order:
        c = cands(it)
        if not c:
            loose_pool.append(it)
            continue
        for sid in sorted(c):
            how, match = c[sid][:2]
            # a short-form join from an item with a key of its own, not this story's, is
            # coverage of another flaw beside the listing: soft, so it shows on the card
            # but never moves the KEV story's lane (security recheck, 2026-11-23)
            if c[sid][2:] == ('short',) and any((kmap.get(k.lower()) or {}).get('id') != sid for k in ik[id(it)]):
                how = 'product-short'
            if it.get('kev'):
                how = 'kev'
            if how == 'product':
                in_title = mention(it, match) == 'title'
            elif how == 'key' and key_kind(match, keys) == 'name':
                in_title = name_in(it, match, keys) == 'title'  # a variant in the headline counts
            else:
                in_title = match.lower() in it['title'].lower()
            where = 'title' if in_title else 'summary'
            if how == 'key' and match == it.get('article_cve') and match.lower() not in blob(it).lower():
                where = 'article'
            stories[sid]['entries'].append({'item': it, 'how': how, 'match': match, 'where': where})

    unkeyed = []
    # Vendors listed with no products name one product line: TeamViewer, OpenSSL, Redis.
    bare = {v.lower() for v, ps in keys['vendors'].items() if not v.startswith('_') and not ps}
    held = {}
    for s in stories.values():
        for e in s['entries']:
            held[id(e['item'])] = held.get(id(e['item']), 0) + 1

    def owners(s):
        """Vendors a story is about: its KEV vendor and the vendor key of items only it holds."""
        own = {k['vendor'].lower() for k in s['kev']}
        own |= {(vendor_key(e['item'], keys) or '').lower() for e in s['entries']
                if held.get(id(e['item'])) == 1}
        return own

    def kev_story(it):
        """The one story whose KEV entry this item reports, or None.

        Outlets write up a KEV listing within days and often without the id: 'CISA says
        max severity GitLab flaw now exploited in the wild' (BleepingComputer, 2026-10-30,
        a day after CISA listed CVE-2026-97229). So an item that names CISA or KEV,
        reports exploitation, and names in its headline the vendor of a KEV entry added
        from a week before it to a day after, and no other vendor, joins the story
        holding that entry when exactly one story does. The CISA mention is what keeps
        a vendor's other news out: a Google Gemini benchmark piece on 2026-10-30 named
        Google while CISA's Brotli entry was days old.
        """
        if not (CISA_WORDS.search(it['title'])
                or (not it.get('headline_only') and CISA_WORDS.search(it['summary']))):
            return None
        # a sensor network's sighting reads as probing, but it is still about the entry
        if not lane_hits(it, keys) & {'exploited', 'sensor'}:
            return None
        day = (it['published'] or now).date()
        named = {v.lower() for v in vendors_in(it, keys)}
        found = []
        for sid in sorted(stories):
            for k in stories[sid]['kev']:
                added = parse_date(k.get('date_added', ''))
                v = k.get('vendor', '')
                if (added and timedelta(days=-1) <= day - added.date() <= timedelta(days=KEV_NEWS_DAYS)
                        and v and mention(it, v) == 'title' and named <= {v.lower()}):
                    found.append((sid, v))
                    break
        return found[0] if len(found) == 1 else None

    def keyed(s):
        return bool(s['keys']) and not s['keys'][0].startswith('vendor:')

    def attacked(s):
        """In KEV, reported attacked on an earlier day, or by one of today's items that
        joined on a key or product."""
        return bool(s['kev'] or s.get('exploited_by') or s.get('supply_by')) or any(
            lane_hits(e['item'], keys) & ATTACK_HITS for e in s['entries'] if e['how'] not in SOFT_JOINS)

    def products_of(vendor, it, summary=True):
        """keys.json products of vendor that the item names, headline and summary."""
        ps = keys['vendors'].get(vendor) or []
        return {p.lower() for p in ps if mention(it, p) in (('title', 'summary') if summary else ('title',))}

    def story_products(s, vendor):
        """The vendor's products a story's own items name in their headlines, its KEV
        entries name, or a vendor key it saved names. The Linux Kernel story's KEV entry
        names 'Kernel', so 'Hackers backdoor Linux servers using trojanized CWP web
        server' (Nov 6) stays out of it."""
        out = set()
        for e in s['entries']:
            if held.get(id(e['item'])) == 1 and e['how'] not in SOFT_JOINS:
                out |= products_of(vendor, e['item'], summary=False)
        for k in s['kev']:
            out |= {p.lower() for p in keys['vendors'].get(vendor) or []
                    if re.search(r'\b%s\b' % re.escape(p), k.get('product', ''), re.I)}
        vl = 'vendor:%s ' % vendor.lower()
        out |= {k.lower()[len(vl):] for k in s['keys'] if k.lower().startswith(vl)}
        return out

    def vendor_story(it):
        """(story id, vendor) for an item that belongs beside one story, or None.

        The press often writes up an attacked flaw without its id: BleepingComputer's
        'SonicWall warns of new SSL-VPN MFA bypass flaw exploited in attacks' (Nov 7) sat
        as its own row under the SonicWall SonicOS story, and the same happened to two
        Zyxel GS1900 items (Nov 5) and to 'Over 1,000 GitLab servers vulnerable to ongoing
        RCE attacks' (Nov 2), whose GitLab story had last run on Oct 31 (shadow review,
        2026-11-09). So an item that names one vendor in its headline and reports attacks
        or probing joins the one story this run that holds an id, is that vendor's, and
        reads as attacked (in KEV, or reported attacked); failing that, the one such
        saved story active in the last VENDOR_JOIN_DAYS days. Two candidate stories join
        nothing. When the one story's own headlines name a product of the vendor, the
        item must name it too, in its headline or summary: that keeps a Cisco firewall
        headline out of a Cisco ISE story, the case that made vendor-alone joins a rule
        against in the first place. Items with a vendor key a story already holds
        joined it loosely before this is asked."""
        named = vendors_in(it, keys)
        if len(named) != 1 or not lane_hits(it, keys) & ATTACK_HITS:
            return None
        v = named[0]
        vl = v.lower()

        def fits(s):
            own = {o for o in owners(s) if o == vl or o.startswith(vl + ' ')}
            own |= {k for k in s['keys'] if k.lower() == 'vendor:' + vl or k.lower().startswith('vendor:%s ' % vl)}
            return bool(keyed(s) and own and attacked(s))
        found = [s for s in stories.values() if s['entries'] and fits(s)]
        if not found:
            day = (it['published'] or now)
            found = [s for s in stories.values() if not s['entries'] and fits(s)
                     and (parse_date(s.get('last_seen') or '') or day - timedelta(days=999))
                     >= day - timedelta(days=VENDOR_JOIN_DAYS)]
        if len(found) != 1:
            return None
        theirs = story_products(found[0], v)
        if theirs and not products_of(v, it) & theirs:
            return None
        return found[0]['id'], v

    for it in loose_pool:
        # a tally of flaws joins no story on a vendor or product name either
        if tally(it):
            unkeyed.append(dict(it, why=None))
            continue
        hit = kev_story(it)
        if hit:
            stories[hit[0]]['entries'].append({'item': it, 'how': 'kev-vendor', 'match': hit[1], 'where': 'title'})
            continue
        vk = vendor_key(it, keys) if looks_like_vuln(it, keys) else None
        # A headline naming only a vendor listed with no products joins the one story
        # this run that is that vendor's, loosely, and never opens one. On 2026-10-31
        # The Hacker News's TeamViewer headline had no id while SecurityWeek's carried
        # it, so one flaw showed as a story and a separate row.
        if vk and vk.lower() in bare and len(vendors_in(it, keys)) == 1:
            mine = [s for s in stories.values() if s['entries'] and s['keys']
                    and not s['keys'][0].startswith('vendor:') and vk.lower() in owners(s)]
            # with none this run, the story that kept this vendor from an earlier day
            if not mine and ('vendor:' + vk).lower() in kmap:
                mine = [kmap[('vendor:' + vk).lower()]]
            if len(mine) == 1:
                mine[0]['entries'].append({'item': it, 'how': 'loose', 'match': vk, 'where': 'title'})
                continue
        # A vendor alone is neither a flaw nor a campaign: a 'Cisco' story held two
        # firewall zero-days and an SD-WAN flaw, and one 'Google' story would collect
        # every Google headline for 30 days. Vendors with products never join on the
        # vendor alone, so the two Cisco firewall headlines stay rows beside Cisco ISE.
        if not vk or vk.lower() in vendors:
            # ... unless it reports attacks and its vendor has one attacked story
            hit = vendor_story(it)
            if hit:
                stories[hit[0]]['entries'].append({'item': it, 'how': 'vendor', 'match': hit[1], 'where': 'title'})
            else:
                unkeyed.append(dict(it, why=None))
            continue
        hits = sorted({sid for sid, s in stories.items()
                       if any(vendor_key(e['item'], keys) == vk for e in s['entries'])})
        target = stories[hits[0]] if len(hits) == 1 else None
        if target is None:
            key = 'vendor:' + vk
            target = kmap.get(key.lower()) or new_story(key)
            register(target, key)
        target['entries'].append({'item': it, 'how': 'loose', 'match': vk, 'where': 'title'})

    homes = {}
    for s in stories.values():
        for e in s['entries']:
            homes[id(e['item'])] = homes.get(id(e['item']), 0) + 1

    # Unbound sightings (spec S3.6, names P4): a name no list entry gives, printed by an
    # item sitting on two stories and held by neither, binds to nothing. The Hacker News's
    # 'Adobe Commerce PolyShell attacks ... as Brotli exploit traffic emerges' sits under
    # both stories; each records it as 'sighted', and names_state keeps one sighting.
    for it in order:
        if homes.get(id(it), 0) < 2:
            continue
        loose_names = [k for k in ik[id(it)] if key_kind(k, keys) == 'name' and k.lower() not in kmap
                       and name_caught(k, keys) != 'listed']
        if not loose_names:
            continue
        sids = sorted(s['id'] for s in stories.values() if any(e['item'] is it for e in s['entries']))
        for sid in sids:
            for n in loose_names:
                stories[sid].setdefault('sighted', []).append({'name': n, 'item': it, 'stories': sids})

    # A keyed story keeps the vendor and product its own items name, saved with its
    # keys, so a later day's headline with no id joins it instead of opening a loose
    # story beside it: the CVE often reaches one outlet's feed while coverage of the
    # flaw runs for days. A pair two stories name this run goes to neither, and a pair
    # a story already holds stays with that story, since stories never merge.
    # A headline listing the affected products of several vendors names none of them as
    # the subject: 'Java4Shell Flaw (CVE-2026-114938) Enables Pre-Auth RCE in Jira,
    # Jenkins, Keycloak and More' (2026-11-18) would have saved Jenkins to the Java
    # story, and any Jenkins flaw for the next 30 days would have joined it. A vendor
    # counts when the headline names it or one of its products; generic product words
    # (Database, Java, Cloud) do not count, so 'Jira' names Atlassian but 'database'
    # names no one.
    generic = {g.lower() for g in keys.get('generic_products', [])}

    def headline_vendors(it):
        named = {v.lower() for v in vendors_in(it, keys)}
        for v, ps in keys['vendors'].items():
            if not v.startswith('_') and any(p.lower() not in generic and mention(it, p) == 'title'
                                             for p in ps or []):
                named.add(v.lower())
        return named

    claims = {}
    for sid in sorted(stories):
        s = stories[sid]
        if not s['entries'] or not s['keys'] or s['keys'][0].startswith('vendor:'):
            continue
        for e in s['entries']:
            one = homes[id(e['item'])] == 1 and len(headline_vendors(e['item'])) <= 1
            vk = vendor_key(e['item'], keys) if one else None
            if vk and (vk.lower() not in vendors or vk.lower() in bare):
                claims.setdefault('vendor:' + vk, set()).add(sid)
    for key in sorted(claims):
        if len(claims[key]) == 1 and key.lower() not in kmap:
            register(stories[next(iter(claims[key]))], key)

    # A KEV listing the clean-up on load took off a story follows its CVE to the story
    # holding it now, with its product terms. While no story with an item today holds the
    # CVE it stays where it was, with its learned record, so it is saved (only stories
    # with items are saved again) and the next run tries again. It waits in 'kev_parked',
    # never in 'kev': read as the story's own it dated the card's KEV chip, gave a story
    # with no listing of its own a KEV chip, and put 'Check Point Multiple Products' in a
    # PHP story's marker texts (code review M1 of the first-run follow-up, 2026-11-29).
    # story_state saves the two together, and the next load parks it again.
    for x, old, recs in orphan_kev:
        home = kmap.get(x['cve'].lower())
        if home is None or not home['entries']:
            old.setdefault('kev_parked', []).append(x)
            old['learned_before'] += recs
            continue
        if x['cve'] not in {y['cve'] for y in home['kev']}:
            home['kev'].append(x)
        for t in kev_terms(x, keys):
            if t not in home['terms']:
                home['terms'].append(t)

    touched = []
    for s in stories.values():
        if not s['entries']:
            continue
        for e in s['entries']:
            e['alone'] = homes[id(e['item'])] == 1
        for e in s['entries']:
            it = e['item']
            s['seen'][it.get('key') or normalize_url(it['link'])] = item_day(it, now)
        s['first_seen'] = s['first_seen'] or min(s['seen'].values())
        s['entries'].sort(key=lambda e: (e['item']['published'] or now, e['item']['source']), reverse=True)
        s['latest'] = max(e['item']['published'] or now for e in s['entries'])
        s['title'] = story_title(s, keys)
        # a listed name whose learned ids differ (spec S3.7): said on every card holding
        # either set, and neither is carried
        held = {k.upper() for k in s['keys']}
        s['name_conflicts'] = [
            '%s is %s in the analyst\'s names list but %s in names Bugatu learned from earlier coverage, a conflict, '
            'so Bugatu carries neither set of ids' % (n, ', '.join(listed), ', '.join(learned))
            for n, listed, learned in
            (reg_conflicts[c] for c in sorted(reg_conflicts)) if held & set(listed + learned)]
        touched.append(s)
    touched.sort(key=lambda s: (-s['latest'].timestamp(), s['title'].lower()))
    return touched, unkeyed, left_out


def story_title(s, keys):
    """One flaw name; else the KEV product; else vendor and product; else the first key.

    A story with several names and a KEV entry takes the product instead, because no one
    outlet's coinage is the neutral name. Variants of one listed name are one name: since
    the names seed (2026-11-25) Node2Shell, Broccoli2Shell and HTTP2Shell are one entry,
    and the Brotli story is titled Node2Shell.

    Vendor and product come only from items that sit in this story alone: the Metasploit
    wrap-up names six CVEs and MongoDB, and none of the six is a MongoDB flaw.
    """
    names = [k for k in s['keys'] if key_kind(k, keys) == 'name' and named_today(s, k, keys)]
    if len(names) == 1 or (names and not s['terms']):
        return max(names, key=lambda n: (sum(1 for e in s['entries'] if name_in(e['item'], n, keys)),
                                         -names.index(n)))
    if s['terms']:
        title = ' and '.join(s['terms'])
        vendor = s['kev'][0]['vendor'] if s['kev'] else ''
        # 'Community Edition and Enterprise Edition' needs its GitLab; 'PHP' is already
        # the PHP Group's own name, and 'Adobe Commerce' carries its vendor
        lead = title.split()[0].lower()
        if vendor and lead not in vendor.lower() and vendor.lower() not in s['terms'][0].lower():
            return '%s %s' % (vendor, title)
        return title
    # a loose story is named by its pair; a keyed story that kept a pair is not
    if s['keys'] and key_kind(s['keys'][0], keys) == 'vendor':
        return s['keys'][0][len('vendor:'):]
    first = s['keys'][0] if s['keys'] else s['entries'][0]['item']['title']
    vks = [vendor_key(e['item'], keys) for e in s['entries'] if e.get('alone')]
    vks = [v for v in vks if v]
    if not vks:
        return first
    vk = max(sorted(set(vks)), key=vks.count)
    vendors = {v.lower() for v in keys['vendors'] if not v.startswith('_')}
    # vendor and product name the flaw; a vendor alone needs the id beside it
    return vk if vk.lower() not in vendors else '%s %s' % (vk, first)


def named_today(s, name, keys):
    """May a story title itself by this name today? A listed name with ids only when one
    of today's items names it or carries one of its ids; any other name always. The
    analyst, 2026-11-25: on Nov 20 the Linux Kernel story, holding Fragnesia, carried only
    a KVM flaw and NGINX bugs joined by the product name, and a card titled Fragnesia
    over them would be read as naming one of those. It keeps its product title and the
    card still says it is known as Fragnesia."""
    e = name_entry(name, keys)
    if not e or not e.get('ids'):
        return True
    ids = [i.upper() for i in e['ids']]
    for x in s['entries']:
        it = x['item']
        if name_in(it, name, keys):
            return True
        have = {c.upper() for c in cves_in(it)} | {(it.get('kev') or {}).get('cve', '').upper(),
                                                   (it.get('article_cve') or '').upper()}
        if any(i in have or re.search(r'(?<![\w-])%s(?![\w-])' % re.escape(i), blob(it), re.I) for i in ids):
            return True
    return False


def link_social(posts, stories, prior, keys, now=None):
    """Social posts against the stories, read only. Returns (matched, unlinked, left_out):
    matched is [(post, [(story id, story title, what matched)])], unlinked the posts no
    story claims that read as vulnerability or exploitation news, left_out the rest.

    Posts are unverified, so link_stories never sees them: a post never opens a story,
    teaches one a name or counts as coverage (attach_posts lets its words count toward
    the lane, since 2026-11-01). It sits beside every story
    whose CVE, advisory id or name it carries, or whose KEV product it names under the
    rule for a news summary ('PHP' no, 'Brotli' yes, since a post is all body text).
    Saved stories with no news today count too, so a post on a KEV entry no outlet has
    covered still finds it.
    """
    now = now or datetime.now(timezone.utc)
    idle = now - timedelta(days=STORY_IDLE_DAYS)
    pool = {s['id']: (s['title'], s['keys'], s['terms']) for s in stories}
    for sid, rec in (prior or {}).items():
        if sid not in pool and (parse_date(rec.get('last_seen', '')) or idle) > idle:
            # a name the list bound is not the quiet story's to match or show: the list
            # may have moved it since (code recheck M1b; link_stories binds it again)
            bound = {b.lower() for b in rec.get('bound', [])}
            ks = [k for k in rec.get('keys', []) if k.lower() not in bound]
            title = rec.get('title') or sid
            if title.lower() in bound:
                title = next((k for k in ks if key_kind(k, keys) in ('cve', 'id')), sid)
            pool[sid] = (title, ks, rec.get('terms', []))
    matched, unlinked, left_out = [], [], []
    far = datetime.max.replace(tzinfo=timezone.utc)
    for p in sorted(posts, key=lambda i: (i['published'] or far, i['source'], i['link'])):
        hits = []
        for sid in sorted(pool):
            title, ks, terms = pool[sid]
            how = post_match(p, ks, terms, keys)
            if how:
                hits.append((sid, title, how))
        if hits:
            matched.append((p, hits))
        elif in_scope(p, keys) and not relay_noise(p, keys):
            unlinked.append(p)
        else:
            left_out.append(p)
    return matched, unlinked, left_out


# The noise labels a relay feed's post is read against (relay_noise).
POST_NOISE_LABELS = ('arrest, sentencing or takedown', 'court ruling', 'funding or business')


def relay_noise(p, keys):
    """The noise label a relay feed's post matches, or None. A relay post (feeds.json
    'relay': Dark Web Informer) rewrites an outlet's headline, so the court and business
    patterns that keep an outlet's item off the page apply to it too (2026-11-18: a
    sentencing post on 'sexually exploiting' and an acquittal post on 'exploiting a
    vulnerability' reached the Social posts panel). Only the unlinked path reads it: a
    post carrying a story's id or name still sits beside the story, as an outlet's court
    piece naming a CVE keeps its id. A reporter's or researcher's own post is not read
    this way, because one line of a newsletter post ('US arrests an AI deepfake gang',
    Catalin Cimpanu, Nov 9) would drop the post's other headlines with it. A post naming
    a CVE id is never noise, as for an outlet's item: its id still reaches the copy list."""
    text = p.get('summary') or ''
    if not p.get('relay') or CVE_RE.search(text):
        return None
    pats = keys['noise']['title_patterns']
    return next((label for label in POST_NOISE_LABELS
                 if any(re.search(x, text, re.I) for x in pats.get(label, []))), None)


def post_match(p, ks, terms, keys):
    """What a post shares with a story (its keys and terms), by link_social's rule: a
    CVE, advisory id or name the post carries, or a strong term it names. None if nothing."""
    how = next((k for k in ks if key_kind(k, keys) != 'vendor'
                and (name_in(p, k, keys) if key_kind(k, keys) == 'name' else mention(p, k))), None)
    return how or next((t for t in terms if strong_term(t) and mention(p, t)), None)


# How far back a researcher's post can be the first word on a story that opens today.
FIRST_POST_DAYS = 14


def first_posts(stories, earlier, keys):
    """Mark each story that opens today with the earliest researcher post that carries one
    of its keys or strong terms and came before its first item, as s['first_post']
    (source, link, date).

    The analyst, 2026-11-12: a researcher's drop 'could be the start of stories'. A post
    still never opens a story, names one or counts as coverage; when outlets later cover
    the flaw and a story opens, its card says who posted first. earlier is this run's
    researcher posts and those the last FIRST_POST_DAYS days' issues saved in their inputs
    (researcher_history), saved in this run's inputs so a replay reads the same ones.
    story_state saves first_post with the story and link_stories carries it back, so the
    line stays on the story's card on later days and on the weekly page (the analyst,
    2026-11-12)."""
    far = datetime.max.replace(tzinfo=timezone.utc)
    for s in stories:
        if not s.get('is_new'):
            continue
        start = min((e['item']['published'] or far) for e in s['entries'])
        found = [p for p in earlier
                 if p['published'] and p['published'] < start and post_match(p, s['keys'], s.get('terms', []), keys)]
        if found:
            p = min(found, key=lambda p: (p['published'], p['link']))
            s['first_post'] = {'source': p['source'], 'link': p['link'], 'date': p['published'].isoformat()}


def first_post_line(fp):
    """'First posted on X by MSNightmare2000, Nov 11' for a story's first_post."""
    who, sep, platform = fp['source'].rpartition(', ')
    if not sep:
        return 'First posted by %s, %s' % (fp['source'], iso_label(fp['date']))
    return 'First posted on %s by %s, %s' % (platform, who, iso_label(fp['date']))


def researcher_history(now, days=FIRST_POST_DAYS):
    """The researcher posts (feeds.json 'researcher') the saved issues of the last days
    before today kept in their inputs, each once, as saved. For first_posts."""
    out, keys_seen = [], set()
    today = now.strftime('%Y-%m-%d')
    start = (now - timedelta(days=days)).strftime('%Y-%m-%d')
    for day in saved_issue_days():
        if not (start <= day < today):
            continue
        try:
            data = load_issue(day)
        except Exception:
            continue
        for it in (data.get('inputs') or {}).get('items', []):
            k = it.get('key') or normalize_url(it.get('link', ''))
            if it.get('researcher') and it.get('social') and k not in keys_seen:
                keys_seen.add(k)
                out.append(it)
    return out


def story_reports(s, keys, now, hit='exploited'):
    """{source: 'YYYY-MM-DD'} for this run's items and posts in story s whose own wording
    reports attacks ('supply' for supply chain attacks), each source at the earliest date
    it did, counted the way today_lane counts."""
    entries = counted_entries(s)
    return reports_in([e['item'] for e in entries] + list(s.get('posts') or []), keys, now, hit,
                      places=not has_id(s.get('keys'), keys))


# what story_state saves per lane hit: the outlets and the day each first reported it
REPORT_FIELDS = (('exploited', 'exploited_by'), ('supply', 'supply_by'))


def reports_in(items, keys, now, hit='exploited', places=True):
    out = {}
    for it in items:
        if hit in item_hits(it, keys, places):
            day = (it['published'] or now).strftime('%Y-%m-%d')
            if it['source'] not in out or day < out[it['source']]:
                out[it['source']] = day
    return out


def story_state(stories, prior, now, keys=None, matched=(), modules=(), rollups=()):
    """Saved story state: this run's stories merged over the prior ones, idle ones dropped.

    Per-day counts are kept as item URL to day, so a rerun with --all counts each item
    once instead of twice. With keys, each story also keeps the outlets that reported it
    exploited and the day each first did ('exploited_by'), so a later day's issue can keep
    it under Reported exploitation when that day's coverage does not repeat it, and
    likewise the outlets that reported it as a supply chain attack ('supply_by').

    matched is link_social's posts beside stories. A post reporting attacks on a saved
    story that has no news today joins that story's 'exploited_by' or 'supply_by' too,
    and nothing else of it changes: a post is not coverage, so 'last_seen' stays.

    modules is this run's Metasploit Wrap Ups (MODULE_ROLLUP). A wrap-up opens no story
    and sits on no card, but every saved story holding a CVE it names records its link in
    'seen' (since 2026-11-02, after a code review): the KEV panel then counts the module
    as coverage on every day of its window, not only the wrap-up's day, and the research
    desk lists it as new since a capture. 'last_seen' stays, so a wrap-up alone never
    keeps an idle story alive, and a CVE no saved story holds gets nothing. The link also
    goes in 'modules' (since 2026-11-17), so the KEV panel can say an entry only a wrap-up
    covers is in a Metasploit roll-up rather than in a story it cannot link to.

    rollups is this run's patch roll-ups. Every saved story holding a KEV entry whose
    vendor and product or flaw name a roll-up's headline names (rollup_names_kev) records
    the roll-up's link in 'rollups', not 'seen': a roll-up is not coverage of one flaw,
    but the KEV panel should not say 'no coverage' all week for a flaw the roll-ups led
    with (shadow review, 2026-11-16, the Outlook zero-day).
    """
    idle = now - timedelta(days=STORY_IDLE_DAYS)
    out = {sid: dict(rec) for sid, rec in (prior or {}).items()
           if (parse_date(rec.get('last_seen', '')) or idle) > idle}
    today = {s['id'] for s in stories}

    def merged(have, new):
        reported = dict(have or {})
        for src, day in new.items():
            if src not in reported or day < reported[src]:
                reported[src] = day
        return reported
    if keys is not None:
        for p, hits in matched or ():
            for sid, _, _ in hits:
                if sid in today or sid not in out:
                    continue
                places = not has_id(out[sid].get('keys'), keys)
                for hit, field in REPORT_FIELDS:
                    reported = merged(out[sid].get(field), reports_in([p], keys, now, hit, places))
                    if reported:
                        out[sid][field] = reported
    for s in stories:
        # a saved story whose only items today are another flaw's news beside its KEV
        # listing ('product-short') keeps its last_seen, so it does not look active to
        # the vendor join's VENDOR_JOIN_DAYS window (security recheck, 2026-11-23)
        short_only = s.get('last_seen') and s['entries'] and all(e['how'] == 'product-short' for e in s['entries'])
        rec = {
            # a parked listing (the orphan hand-back in link_stories) is saved with the
            # story's own so the next run can hand it on; nothing in this run reads it
            'title': s['title'], 'keys': s['keys'], 'terms': s['terms'], 'kev': s['kev'] + s.get('kev_parked', []),
            'first_seen': s['first_seen'], 'last_seen': s['last_seen'] if short_only else now.isoformat(),
            'seen': s['seen'],
            'learned': s['learned_before'] + [dict(l) for l in s['learned']],
        }
        for hit, field in REPORT_FIELDS:
            reported = merged(s.get(field), story_reports(s, keys, now, hit) if keys is not None else {})
            if reported:
                rec[field] = reported
        if s.get('first_post'):
            rec['first_post'] = dict(s['first_post'])
        if s.get('bound'):
            # the names the list bound this run (link_stories' bind): the next run leaves
            # them out when it loads the story and binds them again only if the list
            # still gives the story all their ids
            rec['bound'] = list(s['bound'])
        # the priority marker's readings, for the next run to compare against
        mark = s.get('priority') or ((prior or {}).get(s['id']) or {}).get('priority')
        if mark:
            rec['priority'] = mark
        # a story back with a new item keeps the wrap-ups and roll-ups saved on earlier
        # days, so the KEV panel still knows which of its 'seen' links were wrap-ups
        for f in ('modules', 'rollups'):
            if ((prior or {}).get(s['id']) or {}).get(f):
                rec[f] = dict(prior[s['id']][f])
        out[s['id']] = rec
    for it in modules:
        ids = {c.upper() for c in cves_in(it)}
        url, day = it.get('key') or normalize_url(it['link']), item_day(it, now)
        for rec in out.values():
            if ids & {k.upper() for k in rec.get('keys', [])}:
                if url not in rec.get('seen', {}):
                    # a copy: for this run's stories 'seen' is the story's own dict
                    rec['seen'] = dict(rec.get('seen') or {}, **{url: day})
                if url not in (rec.get('modules') or {}):
                    rec['modules'] = dict(rec.get('modules') or {}, **{url: rec['seen'][url]})
    for it in rollups:
        url, day = it.get('key') or normalize_url(it['link']), item_day(it, now)
        for rec in out.values():
            # its own listings only: a parked one would file a Check Point roll-up under
            # PHP2Shell (code recheck of the first-run follow-up, 2026-11-29)
            if url not in (rec.get('rollups') or {}) and any(rollup_names_kev(it['title'], k)
                                                             for k in held_kev(rec)):
                rec['rollups'] = dict(rec.get('rollups') or {}, **{url: day})
    return out


# ------------------------------------------------------------- priority (shadow)
#
# The story priority marker (priority.py): computed every run and saved in the issue data and
# stories.json. It ran in shadow mode, shown on no page, from 2026-10-31 until the
# analyst's second shadow review; since 2026-11-17 the daily page shows its Investigate
# today rows (issue.investigate_section), and version 2 stays in shadow. priority.py holds the
# tree; this part reads what it needs from the stories link_stories built.

def carries(it, k, keys):
    """Does this item print key k itself? A KEV entry carries only its own CVE.

    An id read from the article text (article_ids) counts for an item whose feed text
    names no CVE, as it does where item_keys keys the item. Until 2026-11-17 it keyed the
    story but was never read: on Nov 10 the Chrome zero-day's story sat under Reported
    exploitation reading no known exploitation, its three outlets' attack reports unread,
    and on Nov 13 so did N-able N-central's CVE-2026-90436 (shadow review 2026-11-16)."""
    if it.get('kev'):
        return it['kev']['cve'].upper() == k.upper()
    kind = key_kind(k, keys)
    if kind == 'cve':
        cves = cves_in(it) or ([it['article_cve'].upper()] if it.get('article_cve') else [])
        return k.upper() in cves
    if kind == 'id':
        return k.lower() in {x.lower() for x in advisory_ids_in(it, keys)}
    return False


def kev_for(k, s, catalog):
    """A CVE key's KEV record: the whole catalog first, so the compromise-check flag is
    current and an entry from before the window counts, else the story's own record."""
    rec = (catalog or {}).get(k.upper())
    return rec or next((x for x in s['kev'] if x['cve'].upper() == k.upper()), None)


def lane_reading(lane, by, kinds):
    """One reading from a lane, for a story with no id or an unlinked item: the page's
    own lane, so the marker and the page never disagree about it."""
    ex = {'exploited': 'Reported*', 'supply': 'Reported*', 'probing': 'Suspected*'}.get(lane, 'No Known*')
    srcs = (by.get(lane) or [src for src, _ in by.get('%s_before' % lane, [])]) if ex != 'No Known*' else []
    return {'exploitation': ex, 'kev': False, 'kev_added': '', 'forensic_triage': False, 'ransomware': '',
            'module': False, 'outlets': srcs, 'supply': lane == 'supply',
            'news_only': ex != 'No Known*' and bool(srcs) and all(source_kind(x, kinds) == 'news' for x in srcs),
            # the sources that are not social posts, for priority.several_outlets
            'news_outlets': len({x for x in srcs if source_kind(x, kinds) != 'social'})}


def source_kind(src, kinds):
    """A source's kind: today's, else 'social' for a social feed and 'news' for the rest,
    so an earlier day's post is not counted as an outlet (code review, 2026-11-17)."""
    return kinds.get(src) or ('social' if src in social_sources() else 'news')


def priority_readings(s, keys, catalog, modules=frozenset()):
    """(readings by key, story facts) for one story; priority.py lists the fields.
    modules: the CVE ids, upper case, a Metasploit Wrap Up in this run names. A wrap-up
    opens no story since 2026-11-02, so its modules reach a story that holds the CVE
    from here rather than from an item in the story.

    Per CVE or advisory id, from the items that print that id, so the Linux Kernel
    story's two CVEs read apart: CVE-2026-46300 is in KEV, while CVE-2026-98432 (the
    TCP flaw a model exploited in a lab) only joined it on the product name. An item
    that names one of the story's flaw names and sits in no other story counts for
    every id, since a name belongs to one story. An id whose own items report a supply
    chain attack reads Reported* like one whose items report exploitation; until
    2026-11-01 every id in a Supply chain story read Reported*, so a second CVE patched
    in the same release read as attacked. A story with no id gets one reading, from its
    lane.
    """
    lane, by = story_lane(s, keys)
    kinds = {e['item']['source']: e['item'].get('kind', 'news') for e in s['entries']}
    kinds.update({p['source']: 'social' for p in s.get('posts') or []})
    # agency_or_research_alone feeds the 'First item from an agency or a research team'
    # change: a roundup shared with other stories does not count (docs: 'A shared
    # roundup is not the first research item'). agency_or_research, any such item,
    # feeds the outcome. The alone flag sits inside the broad one. An item the AI second
    # read moved counts for neither (moved_by_read).
    counted = [e for e in s['entries'] if not moved_by_read(e['item'])]
    broad = any(e['item'].get('kind') in ('agency', 'research') for e in counted)
    facts = {'lane': lane, 'correction': bool(by.get('correction')), 'agency_or_research': broad,
             'agency_or_research_alone': broad and any(
                 e.get('alone') and e['item'].get('kind') in ('agency', 'research') for e in counted)}
    ids = [k for k in s['keys'] if key_kind(k, keys) in ('cve', 'id')]
    if not ids:
        return {priority.STORY: lane_reading(lane, by, kinds)}, facts
    names = [k for k in s['keys'] if key_kind(k, keys) == 'name']
    named = [e['item'] for e in s['entries'] if e.get('alone') and any(name_in(e['item'], n, keys) for n in names)]
    out = {}
    for k in ids:
        support = [e['item'] for e in s['entries'] if carries(e['item'], k, keys)]
        support += [i for i in named if all(i is not x for x in support)]
        hits = {}
        for it in support:
            for h in item_hits(it, keys, places=False):
                hits.setdefault(h, []).append(it)
        rec = kev_for(k, s, catalog) if key_kind(k, keys) == 'cve' else None
        supply = bool(hits.get('supply'))
        if rec:
            ex, basis = 'Reported*', hits.get('supply') or hits.get('exploited', [])
        elif hits.get('supply') or hits.get('exploited'):
            ex, basis = 'Reported*', hits.get('supply') or hits['exploited']
        elif hits.get('probing'):
            ex, basis = 'Suspected*', hits['probing']
        else:
            ex, basis = 'No Known*', []
        out[k] = {
            'exploitation': ex, 'kev': bool(rec), 'kev_added': rec['date_added'] if rec else '',
            'forensic_triage': bool(rec) and rec.get('forensic_triage') == 'Yes',
            'ransomware': rec.get('ransomware', '') if rec else '',
            'module': k.upper() in modules,
            'outlets': sorted({i['source'] for i in basis if not i.get('kev')}), 'supply': supply,
            'news_only': ex != 'No Known*' and not rec and bool(basis)
            and all(i.get('kind', 'news') == 'news' for i in basis),
        }
    return out, facts


def joined_reports(s, keys):
    """The sources of today's items that joined a story on a vendor or product name
    (SOFT_JOINS) and report attacks themselves, for priority.changes. Such an item moves
    no keyed story's lane, since it may be about another flaw, but an attack it reports
    is news about the story's product: a new victim or target, not more coverage.

    Keyed stories only: a story with no id reads its soft-joined items through its lane
    already. A story whose only item today joined on the vendor counts too (code review,
    2026-11-17): in the Nov 2 to 17 replay that adds WordPress Core on Nov 7, from The
    Hacker News on sites still attackable while the fix installs. The words cannot tell
    a new attack from a restated one. A KEV write-up joined on CISA's vendor
    ('kev-vendor') does not: the listing is its own change, and more outlets on the same
    listing are more coverage. Nor does a short-form join from an item with a CVE of its
    own ('product-short'): that is another flaw's news beside the listing (security
    recheck, 2026-11-23). lane_check_items asks the second read about these items,
    so a moved one drops out here."""
    if s.get('is_new') or not has_id(s.get('keys'), keys):
        return []
    out = []
    for it in joined_items(s, keys):
        if it['source'] not in out:
            out.append(it['source'])
    return out


def joined_items(s, keys):
    """The items joined_reports reads: today's vendor, product or loose joins in a keyed
    story, not KEV entries or KEV write-ups, that report attacks themselves."""
    return [e['item'] for e in s['entries']
            if e['how'] in SOFT_JOINS and e['how'] not in ('kev-vendor', 'product-short') and not e['item'].get('kev')
            and item_hits(e['item'], keys, places=False) & set(REPORTED)]


def moved_by_read(it):
    """True for an item the AI second read judged 'no attack' and moved out of Reported
    exploitation (apply_read_moves). Such an item never counts toward priority: not as an
    agency or research item, and not for a team profile name in its headline (the
    analyst, 2026-12-01: SANS ISC's Dec 1 diary on a cryptographic weakness, moved out,
    read as the kernel story's 'First item from an agency or a research team' and
    sent CVE-2026-46300, in KEV since Oct 28, to the top of Investigate today). Its lane
    already follows the move, since lane_detail reads a moved item without its attack
    words. Correction words are the one thing such an item still carries: a retraction is
    what a 'no attack' read looks like, and it stays a change.

    An item moved to Attackers probing (read_probing) is not counted here: it counts like
    any other probing report, research team and profile included (the analyst's choice,
    2026-12-01), so a VulnCheck canary sighting the read moved weighs what the same
    sighting in probing words does (the Nov 18 probing move)."""
    return bool(it.get('read_no_attack')) and not it.get('read_probing')


def dropped_lifts(its, profile):
    """The reason line for moved items (moved_by_read) whose research-team, agency or team
    profile weight was not counted, or None: a 'no attack' verdict now takes weight off the
    marker, and the read sends many items in one prompt, so a wrong or steered move must
    show on the row (security review, 2026-12-01)."""
    srcs = []
    for it in its:
        if moved_by_read(it) and (it.get('kind') in ('agency', 'research') or priority.match(profile, [it['title']])):
            if it['source'] not in srcs:
                srcs.append(it['source'])
    if not srcs:
        return None
    return ('Not counted: the item from %s, which the AI second read judged not a report of attacks; '
            'it adds no agency, research team or team profile weight.' % and_list(srcs))


def priority_texts(s, catalog, keys):
    """What the team profile is matched against: the story's title, the headlines of
    items that sit in this story alone, and its KEV vendor and product. Never a summary,
    and never a headline shared with another story: the Metasploit wrap-up names
    Langflow, and it made a 4gaBoards story a Langflow match in the Oct 30 trial. Nor the
    headline of an item the AI second read moved (moved_by_read)."""
    texts = [s['title']] + [e['item']['title'] for e in s['entries']
                            if e.get('alone') and not moved_by_read(e['item'])]
    recs = list(s['kev']) + [kev_for(k, s, catalog) for k in s['keys'] if key_kind(k, keys) == 'cve']
    return texts + ['%s %s' % (r.get('vendor', ''), r.get('product', '')) for r in recs if r]


def mark_priority(stories, unlinked, keys, catalog, prior, profile, last_issue, now, modules=(), looked=None):
    """The shadow marker for this run: every story's and unlinked item's outcome, the
    key that drove it, and its reasons in plain words. Sets s['priority'] so that
    story_state saves the readings for the next run to compare against. Unlinked items
    are read before any AI grouping, one by one; lift_ai_groups can afterwards lift one
    to Watch, never to Investigate. The lanes it reads are after the AI second read's
    moves (since 2026-11-17), as the page's are.

    modules: this run's Metasploit Wrap Ups (MODULE_ROLLUP), which open no story. A
    CVE one names is read in the story that holds it; the rest are read on the wrap-up's
    own row, one reading per CVE, so 'Public exploit module, no attacks reported yet'
    still fires. The row is matched against no profile: its headline names several
    products ('Langflow, MongoDB, and More'), and a match there would lift every CVE in it.

    looked: the run's saved lookups (lookups.py), or None when the run had none. With
    them, version 2 (the scorecard) is computed beside each story's outcome; version 1
    stays the outcome of record, and a version 2 failure never touches it."""
    rows, singles, ctx = [], [], []
    today = now.strftime('%Y-%m-%d')
    mods = {c.upper() for it in modules for c in cves_in(it)}
    for s in stories:
        rd, facts = priority_readings(s, keys, catalog, mods)
        hit = priority.match(profile, priority_texts(s, catalog, keys))
        prev = ((prior or {}).get(s['id']) or {}).get('priority')
        old = bool(s['is_new']) and priority.old_flaw_only(rd, today)
        ch, baseline = priority.changes(rd, prev, s['is_new'], last_issue, facts['correction'],
                                        facts['agency_or_research_alone'], old, joined_reports(s, keys))
        keyless = list(rd) == [priority.STORY]
        o, k = priority.decide(rd, hit, bool(ch), keyless, facts['agency_or_research'])
        # saved for the next run's change test: an own item sets it, a run with no agency
        # or research item clears it, and a run whose only ones are shared roundups keeps
        # what was saved, so a roundup neither counts as the first nor uses it up. An agency
        # or research item the second read moved out (moved_by_read) is kept the same way
        # (code review, 2026-12-01): clearing the flag made the next own item 'first' again
        moved_aor = any(moved_by_read(e['item']) and e['item'].get('kind') in ('agency', 'research')
                        for e in s['entries'])
        own = facts['agency_or_research_alone'] or (
            (facts['agency_or_research'] or moved_aor) and bool((prev or {}).get('agency_or_research')))
        dropped = dropped_lifts([e['item'] for e in s['entries'] if e.get('alone') or
                                 e['item'].get('kind') in ('agency', 'research')], profile)
        s['priority'] = {'readings': priority.saved_readings(rd, (prev or {}).get('readings')),
                         'agency_or_research': own,
                         'outcome': o, 'date': now.strftime('%Y-%m-%d')}
        ctx.append((s, rd, facts, hit, ch, keyless, old, dropped))
        rows.append({
            'id': s['id'], 'title': s['title'], 'lane': facts['lane'], 'outcome': o, 'key': k or None,
            'reasons': priority.reasons(o, k, rd.get(k), hit, ch, facts['lane'], today, old) + (
                [dropped] if dropped else []),
            'profile_match': '%s: %s' % hit if hit else None, 'changed': ch, 'baseline': baseline,
            # a KEV listing a wrap-up's module covers is not 'with no coverage'
            'kev_only': bool(s['is_new'] and kev_only(s) and not mods & {x.upper() for x in s['keys']}),
            'keys': {kk: {'exploitation': r['exploitation'], 'forensic_triage': r['forensic_triage'],
                          'module': r['module']} for kk, r in rd.items() if kk}})
    for it in unlinked:
        lane, by = lane_for([it], keys)
        kind = it.get('kind', 'news')
        rd = {priority.STORY: lane_reading(lane, by, {it['source']: kind})}
        # a moved item keeps only the lane the second read left it in (moved_by_read)
        moved = moved_by_read(it)
        hit = None if moved else priority.match(profile, [it['title']])
        aor = kind in ('agency', 'research') and not moved
        # every unlinked item is new this run: seen-state already held back the rest
        o, _ = priority.decide(rd, hit, True, True, aor)
        dropped = dropped_lifts([it], profile)
        singles.append({'title': it['title'], 'source': it['source'], 'link': it['link'], 'lane': lane,
                        'outcome': o, 'reasons': priority.reasons(o, '', rd[priority.STORY], hit,
                                                                  ['New item, not linked to a story.'], lane, today)
                        + ([dropped] if dropped else []),
                        'profile_match': '%s: %s' % hit if hit else None})
    held = {k.upper() for s in stories for k in s['keys'] if key_kind(k, keys) == 'cve'}
    for it in modules:
        rd = {}
        for k in cves_in(it):
            if k.upper() in held:
                continue
            rec = (catalog or {}).get(k.upper())
            rd[k] = {'exploitation': 'Reported*' if rec else 'No Known*', 'kev': bool(rec),
                     'kev_added': rec['date_added'] if rec else '',
                     'forensic_triage': bool(rec) and rec.get('forensic_triage') == 'Yes',
                     'ransomware': rec.get('ransomware', '') if rec else '', 'module': True,
                     'outlets': [], 'supply': False, 'news_only': False}
        if not rd:
            continue
        aor = it.get('kind', 'news') in ('agency', 'research')
        o, k = priority.decide(rd, None, True, False, aor)
        singles.append({'title': it['title'], 'source': it['source'], 'link': it['link'], 'lane': 'research',
                        'outcome': o, 'key': k,
                        'reasons': priority.reasons(o, k, rd[k], None, ['New item, not linked to a story.'],
                                                    'research', today),
                        'profile_match': None})
    card_run = score_run(ctx, rows, singles, looked, catalog, keys, now)
    order = lambda r: (-priority.RANK[r['outcome']], r['title'].lower())
    rows.sort(key=order)
    singles.sort(key=order)
    counts = {o: sum(1 for r in rows + singles if r['outcome'] == o) for o in reversed(priority.OUTCOMES)}
    # shown: the daily page prints version 1's Investigate today rows (since 2026-11-17);
    # an issue saved before then has no 'shown' and its page keeps no panel
    return {'shadow': True, 'shown': True, 'profile': profile['name'], 'last_issue': last_issue, 'counts': counts,
            'stories': rows, 'items': singles, 'scorecard': card_run}


def lift_ai_groups(marker, groups, keys):
    """Unlinked items an AI group shows on one card, where two or more outlets report the
    attacks, read Watch instead of Read only (shadow review, 2026-11-16: Xen Orchestra's
    vendor-confirmed attacks, reported by BleepingComputer and The Hacker News, sat on an
    AI card at Read only on Nov 11). The
    marker reads each unlinked item alone, before any grouping, so a model never decides
    which items are read together; this only lifts an attack report from Read only to
    Watch, never to Investigate, and the reason line says a model grouped the items.
    Counts are redone, version 2's too, since an unlinked item's version 2 is its
    version 1."""
    rows = {(r['source'], r['link']): r for r in marker.get('items') or []}
    lifted = 0
    for g in groups:
        if g.get('ai_trimmed'):
            # a card check_groups left a term out of rests on a thinner basis than the
            # model gave: shown, never lifted (the user's guard, 2026-11-23)
            continue
        its = [e['item'] for e in g['entries']]
        attacked = [it for it in its if item_hits(it, keys) & set(REPORTED)]
        outlets = sorted({it['source'] for it in attacked if not it.get('social')})
        if len(outlets) < priority.MIN_OUTLETS:
            continue
        for it in attacked:
            r = rows.get((it['source'], it['link']))
            if r and r['outcome'] == priority.READ and r['lane'] in REPORTED:
                r['outcome'] = priority.WATCH
                r['reasons'] = ['%s by %s.' % ('Supply chain attack reported' if r['lane'] == 'supply'
                                               else 'Reported as exploited', and_list(outlets)),
                                priority.NEWS_ONLY_ATTACKS if all(i.get('kind', 'news') == 'news' for i in attacked)
                                else None,
                                # the shared terms, the grouping's basis, not the card's title
                                # (code review, 2026-11-19), since this reason shows away from the card;
                                # a link card names the report its articles link (the analyst, 2026-11-19)
                                'No CVE id yet; two or more outlets report the attacks, on a card joining a report '
                                'and the articles that link to it (%s).' % g['entries'][0]['item']['source']
                                if g.get('link_how') else
                                'No CVE id yet; two or more outlets report the attacks, on a card an AI model '
                                'grouped on shared terms (%s).' % ', '.join(g['ai_terms'])]
                r['reasons'] = [x for x in r['reasons'] if x]
                r['lifted'] = 'link-card' if g.get('link_how') else 'ai-group'
                lifted += 1
    if lifted:
        order = lambda r: (-priority.RANK[r['outcome']], r['title'].lower())
        marker['items'].sort(key=order)
        allrows = marker['stories'] + marker['items']
        marker['counts'] = {o: sum(1 for r in allrows if r['outcome'] == o) for o in reversed(priority.OUTCOMES)}
        sc = marker.get('scorecard') or {}
        if sc.get('counts'):
            out = [r.get('v2', {}).get('outcome', r['outcome']) for r in marker['stories']] + \
                  [r['outcome'] for r in marker['items']]
            sc['counts'] = {o: out.count(o) for o in reversed(priority.OUTCOMES)}
    return lifted


_CMAP = {}


def critical_map():
    """critical_software.json, read once a process; None when it is missing."""
    if 'map' not in _CMAP:
        path = os.path.join(HERE, 'critical_software.json')
        _CMAP['map'] = scorecard.load_categories(path) if os.path.exists(path) else None
    return _CMAP['map']


NOT_REACHED = priority.NOT_REACHED


def score_run(ctx, rows, singles, looked, catalog, keys, now):
    """Version 2, the scorecard, for each story mark_priority read (ctx, in rows'
    order), in shadow mode beside version 1. Adds 'v2' to each story row and returns
    the run's summary. Unlinked items and wrap-up rows have no CVE record to read here,
    so their version 2 outcome is their version 1 outcome."""
    if looked is None:
        return {'off': True}
    try:
        cmap = critical_map()
        parents = {c.upper() for c in (catalog or {})}
        for s, rd, facts, hit, ch, keyless, old, _dr in ctx:
            parents |= {k.upper() for k, r in rd.items() if k and r.get('exploitation') in priority.ACTIVE}
        for (s, rd, facts, hit, ch, keyless, old, dropped), row in zip(ctx, rows):
            eo = scorecard.eo_category(cmap, priority_texts(s, catalog, keys)) if cmap else None
            cards = {k: scorecard.card(k.upper(), looked.get('cve', {}).get(k.upper()), looked.get('plugins'),
                                       looked.get('wp_current', ''), looked.get('history'), now, eo)
                     for k in rd if k and key_kind(k, keys) == 'cve'}
            o, by, extra = scorecard.decide(rd, cards, hit, eo, bool(ch), keyless, facts['agency_or_research'],
                                            parents)
            why = priority.reasons(o, by, rd.get(by), hit, ch, facts['lane'], now.strftime('%Y-%m-%d'), old)
            if extra:
                why = [x for x in why if x != NOT_REACHED] + extra
            for k in [k for k, c in cards.items() if c.get('validity') == 'Rejected']:
                use = ', '.join(cards[k].get('replaced_by') or [])
                why.append('Cites %s, a rejected id%s.' % (k, '; use %s' % use if use else ''))
            if dropped:
                why.append(dropped)
            row['v2'] = {'outcome': o, 'key': by or None, 'reasons': why,
                         'eo_critical': '%s: %s' % eo if eo else None, 'cards': cards,
                         'lines': {k: scorecard.card_lines(c, now.strftime('%Y-%m-%d')) for k, c in cards.items()}}
            if s.get('priority'):
                s['priority']['v2'] = o
        out = [r.get('v2', {}).get('outcome', r['outcome']) for r in rows] + [r['outcome'] for r in singles]
        return {'counts': {o: out.count(o) for o in reversed(priority.OUTCOMES)},
                'differ': sum(1 for r in rows if r.get('v2') and r['v2']['outcome'] != r['outcome']),
                'lookups': {'cves': len(looked.get('cve') or {}), 'plugins': len(looked.get('plugins') or {}),
                            'errors': looked.get('errors', 0), 'wp_current': looked.get('wp_current', '')}}
    except Exception as e:
        for r in rows:
            r.pop('v2', None)
        for s, _rd, _f, _h, _c, _k, _o, _dr in ctx:
            (s.get('priority') or {}).pop('v2', None)
        return {'error': '%s: %s' % (type(e).__name__, e)}


def priority_line(marker):
    """One line for the run's console output."""
    if marker.get('error'):
        return 'priority marker failed (the daily page says the check did not run): %s' % marker['error']
    c = marker['counts']
    line = ('priority marker (investigate today on the daily page; profile %s): %d investigate today, '
            '%d watch for change, %d read only' % (marker['profile'], c[priority.INVESTIGATE], c[priority.WATCH],
                                                   c[priority.READ]))
    sc = marker.get('scorecard') or {}
    if sc.get('error'):
        line += '; scorecard failed: %s' % sc['error']
    elif sc.get('counts'):
        v = sc['counts']
        line += ('; scorecard (version 2): %d investigate today, %d watch for change, %d read only, %d differ '
                 '(%d CVE records, %d plugins, %d lookup errors)') % (
            v[priority.INVESTIGATE], v[priority.WATCH], v[priority.READ], sc['differ'],
            sc['lookups']['cves'], sc['lookups']['plugins'], sc['lookups']['errors'])
    return line


# -------------------------------------------------------------------------- state

def load_state():
    if not os.path.exists(STATE):
        return {'seen_urls': [], 'runs': []}
    with io.open(STATE, encoding='utf-8') as f:
        return json.load(f)


def note_feed(state, feed, items, error, now, via=''):
    """Record one feed's result in state['feeds'] and return its row for the sources section.
    via is the Nitter instance that read an X feed (load_feed_via).

    The state keeps when a feed that loads started returning nothing, because one empty
    response is a quiet day and two weeks of them is a feed that has moved or died.
    """
    rec = state.setdefault('feeds', {}).setdefault(feed['id'], {})
    dates = [i['published'] for i in items if i['published']]
    # A social feed holds only an account's newest posts (about 20). When it is full and
    # even its oldest post is newer than the last good fetch, posts likely fell off its
    # end between runs: Dark Web Informer posted about 28 a day on Mastodon (read from its
    # website since 2026-12-02, 2 to 4 articles a day).
    # A pinned post can be months old, so it is left out of the oldest; full counts the
    # feed's own size where a Nitter feed lost its reposts (parse_nitter's feed_size).
    last = parse_date(rec.get('last_ok') or '')
    own = [i['published'] for i in items if i['published'] and not i.get('pinned')]
    size = max([len(dates)] + [i.get('feed_size', 0) for i in items[:1]])
    gap = bool(not error and feed.get('kind') == 'social' and last and own and size >= GAP_MIN_POSTS
               and min(own) > last)
    if not error:
        rec['last_ok'] = now.isoformat()
        if items:
            rec['empty_since'] = None
            if dates:
                rec['newest'] = max(dates).isoformat()
        elif not rec.get('empty_since'):
            rec['empty_since'] = now.isoformat()
    return {
        'id': feed['id'], 'name': feed['name'], 'kind': feed.get('kind', 'news'),
        'error': error, 'items': len(items), 'new': 0,
        'newest': max(dates) if dates else parse_date(rec.get('newest', '')),
        'empty_since': parse_date(rec.get('empty_since') or ''),
        'lenient': any(i.get('lenient') for i in items),
        # an X feed's Nitter instance, and the gap reading above
        'via': via or next((i['via'] for i in items if i.get('via')), ''),
        'gap': gap,
    }


def stories_path():
    # beside seen.json, so pointing STATE elsewhere moves both
    return os.path.join(os.path.dirname(STATE), 'stories.json')


def load_stories():
    if not os.path.exists(stories_path()):
        return {}
    with io.open(stories_path(), encoding='utf-8') as f:
        return json.load(f)


def stories_text(stories):
    return json.dumps(stories, indent=2, ensure_ascii=False, sort_keys=True)


def state_text(state):
    return json.dumps(state, indent=2, ensure_ascii=False)


def save_stories(stories):
    write_whole(stories_path(), stories_text(stories))


def save_state(state):
    write_whole(STATE, state_text(state))


# ------------------------------------------------------------- the names register
#
# Names outlive stories (the names build, P3; spec build step 3). A story is dropped after
# STORY_IDLE_DAYS, and with it every name it learned: the Google Brotli story learned
# Node2Shell on the Oct 22 to 29 feeds and lost it. state/names.json keeps each name a
# story learned or opened with, and never drops one:
#
#   {"version": 1,
#    "learned": {"GrafanaGhost": {"kind", "ids", "story", "first_seen", "first_seen_at",
#                                 "taught_by": {"source", "date", "link", "title", "how"},
#                                 "last_seen", "caught", "kev"}},
#    "sightings": {}}
#
# Entries are keyed by name, so showcase.py never reads one as a feed row. 'ids' are
# frozen when the name is first recorded: the ids its story held when it took the name
# (frozen_ids); later joins never add to them, so the register never spreads a CVE the
# story borrowed (spec Appendix C). An attack name holds none. 'caught' says how the
# rules caught it ('listed', 'coined' or 'quoted', name_caught). 'sightings' (names seen
# on two stories, held by neither) is P4's and stays as it is here.
#
# The register is written in the run's one commit, after stories.json and before
# seen.json. Each issue saves the register its run started from in its inputs ('names'),
# so the 5 PM update and a replay build from the same start; an issue saved before the
# register has none, and starting_register rebuilds it from the issue's saved stories.
# Since P3 the register is only recorded: no rule reads it yet (P4 adds that).

NAMES_VERSION = 1
# The register never expires, so one hostile item carrying 150 coined names would leave
# 150 entries for good (P3 security review, M4: 40 such items wrote 6,000 entries in one
# run). An item teaches at most this many new names a run; no live item has taught more
# than one. The rest stay on their stories, which expire as before.
NAMES_PER_ITEM = 3
# and one outlet at most this many a run (security recheck: a feed of thousands of items
# would still leave three each); the live register gained 11 names in all of November
NAMES_PER_SOURCE = 10
# a teaching item's link is kept only when it is a web address (security review, L5)
WEB_LINK = re.compile(r'https?://', re.I)


def saved_link(link):
    """A link the register keeps: a web address up to NAMES_LINK_MAX long, else None
    (security review of P3, L5; P4 re-review, M2)."""
    return link if isinstance(link, str) and WEB_LINK.match(link) and len(link) <= NAMES_LINK_MAX else None


def names_path():
    # beside seen.json, like stories.json
    return os.path.join(os.path.dirname(STATE), 'names.json')


def empty_register():
    return {'version': NAMES_VERSION, 'learned': {}, 'sightings': {}}


def check_register(reg, where):
    """reg, when it has the register's shape; ValueError naming where otherwise."""
    def entry_ok(e):
        return (isinstance(e, dict) and isinstance(e.get('ids', []), list)
                and all(isinstance(i, str) for i in e.get('ids', []))
                and all(isinstance(e.get(f), (str, type(None))) for f in ('kind', 'story', 'first_seen', 'last_seen')))
    if not (isinstance(reg, dict) and reg.get('version') == NAMES_VERSION
            and isinstance(reg.get('learned'), dict) and isinstance(reg.get('sightings'), dict)
            and all(entry_ok(v) for v in reg['learned'].values())):
        raise ValueError('%s is not a names register (version %d, with learned and sightings maps)'
                         % (where, NAMES_VERSION))
    return reg


def load_names():
    """state/names.json, or None when there is none: a first run, or a restored backup
    from before the register. starting_register then rebuilds it from stories.json. A
    file that is there but cannot be read raises, as a broken stories.json does: carrying
    on would rebuild the register from the live stories alone and lose every name whose
    story has gone idle. Read by the first edition only, beside load_stories; the 5 PM
    update and a replay start from the register saved in the day's inputs and write the
    file over from it."""
    if not os.path.exists(names_path()):
        return None
    with io.open(names_path(), encoding='utf-8') as f:
        return check_register(json.load(f), names_path())


def names_text(reg):
    return json.dumps(reg, indent=2, ensure_ascii=False, sort_keys=True)


def save_names(reg):
    write_whole(names_path(), names_text(reg))


def register_ids(reg):
    """The ids the register's names hold, upper case: their KEV records go in the saved
    catalog (run_inputs), never in the scorecard's lookups, which would lengthen every
    run by one lookup per id."""
    return {i.upper() for e in ((reg or {}).get('learned') or {}).values() for i in e.get('ids') or []
            if CVE_RE.fullmatch(i)}


def name_caught(k, keys):
    """How the rules caught name key k: 'listed' (keys.json names it), 'coined' (the
    press's coining pattern, sequel marker allowed: 'CitrixBleed 3') or 'quoted' (any
    other name: a quoted phrase a second headline used, 'SSHole', 'Silent Train'). A
    word coined_name_exclusions keeps out of the pattern ('PowerShell', 'WebShell') can
    only have come in through a quote, so it is 'quoted' (P3 security review, H2: as
    'coined' it skipped every quoted-phrase check)."""
    if name_entry(k, keys):
        return 'listed'
    base = ENDS_IN_SEQUEL.sub('', re.sub(r'[ \t]+(?:\d\.\d|[Vv]\d)$', '', k))
    if base.lower() in {e.lower() for e in keys.get('coined_name_exclusions', [])}:
        return 'quoted'
    return 'coined' if re.fullmatch(keys['coined_name_pattern'], base) else 'quoted'


def name_kind(k, keys, heads=(), ids=()):
    """A name's kind (plan call 2): a listed name's entry kind; a coined shape is a flaw;
    a quoted phrase by quoted_kind, from the headlines naming it (heads) and the ids it is
    frozen with."""
    e = name_entry(k, keys)
    if e:
        return e['kind']
    if name_caught(k, keys) == 'coined':
        return 'flaw'
    return quoted_kind(heads, ids, keys)


def quoted_kind(heads, ids, keys):
    """A quoted name's kind (the analyst's call on the P4 items (1) and (6), 2026-12-01,
    changing plan call 2 for quoted names): 'attack' when a headline naming it carries an
    attack word (scope.supply_chain_attack_words: worm, malware, backdoor ...); else 'flaw'
    when it was frozen beside an id or a headline carries a flaw word
    (scope.supply_chain_flaw_words: flaw, vulnerability, zero-day ...); else 'attack'.
    Until then every quoted name was an attack, so SSHole (OpenSSH CVE-2026-123158, named
    beside it) and SignDrop ('New Windows SignDrop zero-day ...') were stored as attacks
    with no ids. An attack word wins, so a campaign quoted beside the CVE it used stays
    an attack and carries none."""
    scope = keys.get('scope') or {}
    low = [h.lower() for h in heads if h]
    if any(has_word(h, scope.get('supply_chain_attack_words', [])) for h in low):
        return 'attack'
    if ids or any(has_word(h, scope.get('supply_chain_flaw_words', [])) for h in low):
        return 'flaw'
    return 'attack'


def story_vendors(held, kev, terms):
    """The vendor and product names a story is about, lower case: its vendor keys, its KEV
    entries' products (alone and after the vendor) and its product terms. What a quoted
    name's own items name, for the quoted-phrase rules in link_stories (phrase_ctx), and
    what a quoted register entry stores ('vendors') so the rules still have it once the
    story has gone (P4 item (1))."""
    return ({x[len('vendor:'):].lower() for x in held if x.startswith('vendor:')}
            | {f.lower() for x in kev or [] for f in (x.get('product'), '%s %s' % (x.get('vendor'), x.get('product')))
               if f and x.get('product')}
            | {t.lower() for t in terms or []})


# a quoted entry stores at most this many vendor names, and any entry this many outlets
NAMES_VENDORS_MAX = 20
NAMES_OUTLETS_MAX = 20
# a name is sighted at most this many times; an item adds at most NAMES_PER_ITEM sightings,
# an outlet NAMES_PER_SOURCE new sighted names a run, and a run NAMES_SIGHTED_PER_RUN in all
# (P4 security re-review, M2: 300 hostile items left 900 sighted names in one run)
NAMES_SIGHTINGS_MAX = 20
NAMES_SIGHTED_PER_RUN = 30
# a saved link is kept only up to this length (M2: 100 KB links made a 2 MB names.json)
NAMES_LINK_MAX = 2048
# distinct outlets a learned name needs before it binds or is taught (security re-review H1)
NAMES_CORROBORATE = 2
BESIDE_RE = re.compile(r'^named it beside (\S+)$')


def refresh_quoted(reg, keys):
    """reg with each quoted entry read again under the P4 rules (the analyst's call,
    2026-12-01: entries saved under the old rules are re-derived on load, so P4's rules
    never read a stale kind). A quoted name no list entry names takes its kind from
    quoted_kind over its teaching headline and the id it was named beside ('named it
    beside CVE-2026-123158'), keeps that id when it is a flaw, and gains an empty
    'vendors' when it has none. The live SSHole entry, an attack with no ids, reads as a
    flaw with OpenSSH CVE-2026-123158. SignDrop, which opened its story and kept no
    headline, stays an attack until the replay from Nov 2 rebuilds it. Other entries are
    left as they are, and so is any entry already saved under the P4 rules (it has
    'vendors'): names_state read its kind over every headline naming it, and reading it
    again from the teaching headline alone turned a campaign whose other headlines say
    'malware' into a flaw with ids (code review of P4, F1 and F3). Changes reg in place
    and returns it."""
    for name, e in (reg.get('learned') or {}).items():
        if (e.get('caught') or name_caught(name, keys)) != 'quoted' or name_entry(name, keys) or 'vendors' in e:
            continue
        t = e.get('taught_by') or {}
        ids = list(e.get('ids') or [])
        m = BESIDE_RE.match(t.get('how') or '')
        if not ids and m and key_kind(m.group(1), keys) in ('cve', 'id'):
            ids = [m.group(1).upper() if CVE_RE.fullmatch(m.group(1)) else m.group(1)]
        kind = quoted_kind([t.get('title') or ''], ids, keys)
        e['kind'] = kind
        e['ids'] = sorted(set(ids)) if kind != 'attack' else []
        if kind == 'attack':
            e['kev'] = {}
        e.setdefault('vendors', [])
    return reg


def frozen_ids(held, learned, name, keys):
    """The ids name is frozen with, from a story's keys (held, in the order the story
    took them) and its learned records: the same reading for a story built this run and
    for one read back from stories.json, so a replay of an old issue and a fresh run
    agree.

    - A name the story learned: the ids listed before it, the ones the story held when an
      item taught it (PHP2Shell, taught beside CVE-2026-109618 and CVE-2026-109619, and
      not the PHP CVE-2026-115560 it took through the name after).
    - A name the story opened with: the story's own ids, those no item taught it.
    - Either way with none, the ids the story first learned through the name, on the
      first day it did (plan call 1: a name with no ids yet is frozen the first time its
      story learns one through it).
    Upper case for CVEs, sorted."""
    low = name.lower()
    order = [k.lower() for k in held]
    taught = {l.get('key', '').lower() for l in learned}
    ids = [k for k in held if key_kind(k, keys) in ('cve', 'id')]
    if low in taught and low in order:
        out = [k for k in held[:order.index(low)] if key_kind(k, keys) in ('cve', 'id')]
    else:
        out = [k for k in ids if k.lower() not in taught]
    if not out:
        via = [l for l in learned if (l.get('match') or '').lower() == low
               and key_kind(l.get('key', ''), keys) in ('cve', 'id') and l.get('key', '').lower() in order]
        first = min((l.get('date') or '' for l in via), default=None)
        out = [l['key'] for l in via if (l.get('date') or '') == first]
    return sorted({k.upper() if CVE_RE.fullmatch(k) else k for k in out})


def name_kev(ids, kev):
    """{CVE: the day CISA listed it} for a name's ids, from a story's KEV records."""
    want = {i.upper() for i in ids}
    return {x['cve'].upper(): x.get('date_added') for x in kev or [] if x.get('cve', '').upper() in want}


def name_record(name, key, sid, held, learned, kev, keys, heads=(), terms=()):
    """A new register entry for name (key as the story holds it), less 'taught_by',
    'first_seen', 'first_seen_at', 'last_seen' and 'outlets', which the caller knows.
    heads are the headlines naming it, which decide a quoted name's kind (quoted_kind);
    a quoted entry also stores its story's vendors (story_vendors, from held, kev and
    terms) for the quoted-phrase rules once the story has gone."""
    caught = name_caught(key, keys)
    listed = name_entry(key, keys)
    if caught == 'quoted':
        ids = frozen_ids(held, learned, key, keys)
        kind = quoted_kind(heads, ids, keys)
    else:
        kind = name_kind(key, keys)
    if kind == 'attack':
        ids = []
    elif listed and listed.get('ids'):
        # a curated flaw holds the ids its entry lists (spec Appendix C; the user's
        # choice on the P3 code review's M1: the live Log4Shell story holds no id)
        ids = sorted({i.upper() if CVE_RE.fullmatch(i) else i for i in listed['ids']})
    elif caught != 'quoted':
        ids = frozen_ids(held, learned, key, keys)
    out = {'kind': kind, 'ids': ids, 'story': sid, 'caught': caught, 'kev': name_kev(ids, kev)}
    if caught == 'quoted':
        out['vendors'] = sorted(story_vendors(held, kev, terms))[:NAMES_VENDORS_MAX]
    return out


def taught_how(l):
    """A learned record's route, as the register says it: 'named it beside CVE-...'."""
    return ('named it beside %s' % l.get('match') if l.get('via') == 'key'
            else 'named it in an item naming %s' % l.get('match'))


def register_keys(keys):
    """keys, or keys.json when None."""
    if keys is not None:
        return keys
    with io.open(os.path.join(HERE, 'keys.json'), encoding='utf-8') as f:
        return json.load(f)


def starting_register(saved, prior, keys=None):
    """The register a run starts from. saved, a register (state/names.json, or an issue's
    saved inputs), is used as it is. None (no file yet, or an issue saved before the
    register) rebuilds it from prior, the saved stories (spec S3.10): every name a story
    holds, except the names the list bound, with the ids frozen_ids reads from the
    story's keys and learned records. A rebuilt name has no link (learned records carry
    none) and its last seen day is its story's. keys defaults to keys.json."""
    keys = register_keys(keys)
    if saved is not None:
        return refresh_quoted(json.loads(json.dumps(check_register(saved, 'the saved register'), ensure_ascii=False)),
                              keys)
    reg, seen = empty_register(), set()
    for sid, rec in sorted((prior or {}).items()):
        bound = {b.lower() for b in rec.get('bound') or []}
        held = [k for k in rec.get('keys') or [] if k.lower() not in bound]
        # what link_stories drops on load is not registered, nor counted in frozen ids
        drop = stray_learned(held, rec.get('learned') or [], keys)
        held = [k for k in held if k.lower() not in drop]
        learned = [l for l in rec.get('learned') or [] if l.get('key', '').lower() not in drop]
        for k in held:
            if key_kind(k, keys) != 'name':
                continue
            name = (name_entry(k, keys) or {}).get('name', k)
            if name.lower() in seen:
                continue
            seen.add(name.lower())
            l = next((l for l in learned if l.get('key', '').lower() == k.lower()), None)
            e = name_record(name, k, sid, held, learned, rec.get('kev'), keys,
                            heads=[l.get('title') or ''] if l else (), terms=rec.get('terms'))
            e['outlets'] = [l['source']] if l and l.get('source') else []
            first = l['date'] if l else (rec.get('first_seen') or '')[:10] or None
            e['taught_by'] = ({'source': l.get('source'), 'date': l.get('date'), 'link': None,
                               'title': (l.get('title') or '')[:NAMES_LINK_MAX] or None, 'how': taught_how(l)} if l else
                              {'source': None, 'date': first, 'link': None, 'title': None, 'how': 'opened the story'})
            e.update(first_seen=first, first_seen_at=None, last_seen=(rec.get('last_seen') or '')[:10] or first)
            reg['learned'][name] = e
    return reg


def names_state(stories, start, now, keys):
    """The register to save: start (starting_register) with this run's stories laid over
    it. Each name a story holds that the list did not bind (bind in link_stories) gets an
    entry when it has none: the item that taught it (the learned record's, its link found
    among the story's items) or, for a name the story opened with, the first item naming
    it ('opened the story'), first seen today, with the teaching item's 'added_at' as the
    time when the 5 PM update fetched it (only when every item naming it came in then).
    A name already registered keeps its kind, ids, story and teacher; it gains today as
    last seen when an item of any story holding it names it, and frozen ids under plan
    call 1 when it had none and this is its own story. An item teaches at most
    NAMES_PER_ITEM new names a run. Nothing is ever dropped."""
    reg = json.loads(json.dumps(start or empty_register(), ensure_ascii=False))
    learned_reg = reg.setdefault('learned', {})
    reg.setdefault('sightings', {})
    index = {n.lower(): n for n in learned_reg}
    per_link = {}  # new entries each teaching item gave this run (NAMES_PER_ITEM)
    day = now.strftime('%Y-%m-%d')
    far = datetime.max.replace(tzinfo=timezone.utc)

    def backs(it, e, name):
        """Does item it, naming e's name, count as an outlet behind it? For an entry with
        ids, only an item carrying one of them (P4 security recheck R1: the press coining
        'OwlShell' for CVE-2026-60000 corroborated a hostile outlet's OwlShell frozen to
        CVE-2026-50000; R1b: an id-less headline that joined the squatted story through
        the name itself did too). For a quoted phrase whose only name-like feature is a
        space ('Patch Tuesday'), only a headline that quotes it: ordinary headlines print
        such words unquoted (R2). Any other item for an entry with no ids."""
        if (e.get('caught') or name_caught(name, keys)) == 'quoted' and not PHRASE_NAME_MARK.search(name) \
                and name.lower() not in {m.group(1).lower() for m in QUOTED.finditer(it.get('title') or '')}:
            return False
        ids = {i.upper() for i in e.get('ids') or []}
        if not ids:
            return True
        return bool(ids & {k.upper() for k in item_keys(it, keys) if key_kind(k, keys) != 'name'})
    for s in sorted(stories, key=lambda s: s['id']):
        bound = {b.lower() for b in s.get('bound') or []}
        learned = list(s.get('learned_before') or []) + list(s.get('learned') or [])
        items = sorted((e['item'] for e in s.get('entries') or []),
                       key=lambda i: (i['published'] or far, i['source'], i['title'], i['link']))
        for k in list(s['keys']):
            if key_kind(k, keys) != 'name':
                continue
            name = (name_entry(k, keys) or {}).get('name', k)
            have = index.get(name.lower())
            # a name the bind gave the story is recorded only when the register already
            # holds it (a learned name bound in P4): the list's names are not learned
            if k.lower() in bound and have is None:
                continue
            naming = [it for it in items if name_in(it, name, keys)]
            if have is not None:
                e = learned_reg[have]
                if naming:
                    e['last_seen'] = max(e.get('last_seen') or day, day)
                    # every distinct outlet naming it in support of its ids (P4 item (3);
                    # two of them let it bind, backs())
                    e['outlets'] = sorted(set(e.get('outlets') or [])
                                          | {i['source'] for i in naming if backs(i, e, name)})[:NAMES_OUTLETS_MAX]
                if k.lower() in bound or e.get('story') != s['id'] or e.get('ids'):
                    continue
                if e.get('caught') == 'quoted' and not name_entry(name, keys):
                    # a quoted name on its own story, with no ids yet: read again over
                    # today's headlines, and frozen under plan call 1 when it is a flaw
                    ids = frozen_ids(s['keys'], learned, k, keys)
                    heads = [i['title'] for i in naming] + [(e.get('taught_by') or {}).get('title') or '']
                    e['kind'] = quoted_kind(heads, ids, keys)
                    e['vendors'] = sorted(set(e.get('vendors') or [])
                                          | story_vendors(s['keys'], s.get('kev'), s.get('terms')))[:NAMES_VENDORS_MAX]
                    if e['kind'] != 'attack' and ids:
                        e['ids'] = ids
                        e['kev'] = name_kev(ids, s.get('kev'))
                elif e.get('kind') != 'attack':
                    e['ids'] = frozen_ids(s['keys'], learned, k, keys)
                    if e['ids']:
                        e['kev'] = name_kev(e['ids'], s.get('kev'))
                continue
            e = name_record(name, k, s['id'], s['keys'], learned, s.get('kev'), keys,
                            heads=[i['title'] for i in naming], terms=s.get('terms'))
            e['outlets'] = sorted({i['source'] for i in naming if backs(i, e, name)})[:NAMES_OUTLETS_MAX]
            # the earliest record, as starting_register takes (P3 code review, L6)
            l = next((l for l in learned if l.get('key', '').lower() == k.lower()), None)
            if l is not None:
                it = next((i for i in items if i['source'] == l.get('source') and i['title'] == l.get('title')), None)
                how = taught_how(l)
            else:
                it = naming[0] if naming else (items[0] if items else None)
                how = 'opened the story'
            link = (it or {}).get('link')
            if link is not None:
                n = per_link[link] = per_link.get(link, 0) + 1
                if n > NAMES_PER_ITEM:
                    continue
            src = l.get('source') if l else (it or {}).get('source')
            if src is not None:
                n = per_link[('source', src)] = per_link.get(('source', src), 0) + 1
                if n > NAMES_PER_SOURCE:
                    continue
            e['taught_by'] = {'source': l.get('source') if l else (it or {}).get('source'),
                              'date': l.get('date') if l else (item_day(it, now) if it else day),
                              'link': saved_link(link),
                              'title': ((l.get('title') if l else (it or {}).get('title')) or '')[:NAMES_LINK_MAX]
                              or None, 'how': how}
            if src is not None and src not in e['outlets']:
                e['outlets'] = sorted(e['outlets'] + [src])[:NAMES_OUTLETS_MAX]
            # the update's time only when every item naming it came in at the update: a
            # name the morning already showed keeps None, though an update item published
            # earlier now teaches it (P3 code review, M2; spec S3.8, S3.9)
            came = [i.get('added_at') for i in (naming or ([it] if it else []))]
            e.update(first_seen=day, first_seen_at=min(came) if came and all(came) else None, last_seen=day)
            learned_reg[name] = e
            index[name.lower()] = name
    # Unbound sightings (spec S3.6): a name an item printed while it sat on two stories,
    # held by neither, so it binds to nothing (link_stories' 'sighted'). One entry per
    # item link, never dropped; a name the register has learned is not sighted again.
    # Capped like learned names (P4 security re-review, M2): an item adds at most
    # NAMES_PER_ITEM sightings, an outlet NAMES_PER_SOURCE new sighted names a run and a
    # run NAMES_SIGHTED_PER_RUN, a name keeps NAMES_SIGHTINGS_MAX rows, and a link or
    # headline is kept only up to its cap.
    sightings = reg['sightings']
    sight_index = {n.lower(): n for n in sightings}
    per_item, per_source, new_names = {}, {}, 0
    for s in sorted(stories, key=lambda s: s['id']):
        for x in s.get('sighted') or []:
            name, it = x['name'], x['item']
            if name.lower() in index:
                continue
            have = sight_index.get(name.lower())
            rows = sightings.get(have, []) if have else []
            link = saved_link(it.get('link'))
            title = (it.get('title') or '')[:NAMES_LINK_MAX]
            if any(r.get('link') == link and r.get('source') == it['source'] and r.get('title') == title
                   for r in rows) or len(rows) >= NAMES_SIGHTINGS_MAX:
                continue
            if per_item.get((it['source'], it['link']), 0) >= NAMES_PER_ITEM:
                continue
            if have is None and (new_names >= NAMES_SIGHTED_PER_RUN
                                 or per_source.get(it['source'], 0) >= NAMES_PER_SOURCE):
                continue
            per_item[(it['source'], it['link'])] = per_item.get((it['source'], it['link']), 0) + 1
            if have is None:
                new_names += 1
                per_source[it['source']] = per_source.get(it['source'], 0) + 1
                have = sight_index[name.lower()] = name
                sightings[have] = rows
            rows.append({'source': it['source'], 'date': item_day(it, now), 'link': link, 'title': title,
                         'stories': sorted(x['stories'])})
    for n in [n for n, rows in sightings.items() if not rows]:
        del sightings[n]
    return reg


# ------------------------------------------------------------- whole-file writes
#
# Every file a run saves is written whole (since 2026-11-18, with the afternoon update): a
# temp file beside the target, flushed and forced to
# disk, then renamed over it, so a crash, a power loss or the task's 15-minute cap leaves
# the old file or the new one, never half of one. Until then each file was written in
# place. A run that saves several files (the issue, its pages, stories.json, seen.json)
# commits them as one: every temp file first, then a journal listing them, then the
# renames. A run stopped between two renames leaves the journal, and the next run
# finishes the renames before it does anything else. usage.jsonl and the pending run
# log stay append-only, and the desk is written as before: it lives in the analysis
# folder, outside the files this protects.

REPLACE_TRIES = 10
REPLACE_PAUSE = 0.1  # the first pause; each one after is REPLACE_PAUSE longer, 4.5 seconds in all
TEMP_RE = re.compile(r'\.tmp-\d+$')

# What the run holding the lock is doing, for the checks deep in a run: 'lock' is its lock
# record (locked() sets it), so a run checks the lock is still its own before it writes
# (hold_lock); 'backup' is the folder holding the files a write replaces, while a replay
# writes, so a stopped write's journal can name it (commit).
RUN_CTL = {'lock': None, 'backup': None}


def replace_file(src, dst):
    """os.replace, tried REPLACE_TRIES times with a growing pause (0.1 s, then 0.2 s, and so
    on, about 5 seconds in all) while another program holds the file (a virus scanner or
    a sync tool; PermissionError on Windows)."""
    for n in range(REPLACE_TRIES):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if n == REPLACE_TRIES - 1:
                raise
            time.sleep(REPLACE_PAUSE * (n + 1))


def write_whole(path, text, newline=None, rename=True):
    """Write text to path whole: into <name>.tmp-<pid> beside it, flushed and forced to
    disk (fsync), then renamed over it (replace_file). A failure before the rename removes
    the temp file and leaves the old file as it was. Returns the temp file's path.

    newline is io.open's. None, the default, writes each '\\n' as the platform's line
    ending, as the state and issue JSON files always were written (CRLF on Windows); the
    HTML pages pass '' to keep '\\n', as they always had. With rename False the temp file
    is left in place for commit() to rename."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = '%s.tmp-%d' % (path, os.getpid())
    try:
        with io.open(tmp, 'w', encoding='utf-8', newline=newline) as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        if rename:
            replace_file(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise
    return tmp


def journal_path():
    return os.path.join(os.path.dirname(STATE), 'commit.journal.json')


def file_sha(path):
    """The SHA-256 of a file's bytes, or None when it cannot be read."""
    try:
        with open(path, 'rb') as f:
            return hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return None


def commit(files, removals=(), at=None, backup=None):
    """Write several files as one.

    files are (path, text) or (path, text, newline) pairs, in the order they are renamed:
    the issue JSON, then the pages, then stories.json, and seen.json last, because
    replacing seen.json is what marks the run's items as used. removals are report pages
    no longer published, deleted after the renames. at is the run's time and backup the
    folder holding the files the write replaces, if any (by default the replay's, from
    RUN_CTL): both go in the journal, for the message of the run that may have to finish
    it. Returns the removals that failed (finish_commit).

    1. Every temp file is written (write_whole, rename=False). A failure here removes the
       temp files written so far and leaves every target as it was.
    2. The journal, state/commit.journal.json, is written whole: each temp file with its
       target and the SHA-256 of its bytes, the removals, the time and the backup folder.
    3. The renames, in order, then the removals, then the journal is removed.

    A stop between two renames leaves the journal and the temp files not yet renamed;
    the next run finishes them (recover_commit) before it reads any state."""
    staged = []
    try:
        for f in files:
            newline = f[2] if len(f) > 2 else None
            tmp = write_whole(f[0], f[1], newline=newline, rename=False)
            staged.append([tmp, f[0], file_sha(tmp)])
        journal = {'at': (at or utcnow()).isoformat(), 'backup': backup if backup is not None else RUN_CTL['backup'],
                   'renames': staged, 'removals': list(removals)}
        write_whole(journal_path(), json.dumps(journal, indent=1, ensure_ascii=False))
    except Exception:
        for staged_file in staged:
            try:
                os.remove(staged_file[0])
            except OSError:
                pass
        raise
    return finish_commit(journal)


def finish_commit(journal, log=print):
    """The renames, the removals and the journal's removal of a commit (above).

    A commit can be finished more than once, so a temp file that is gone was renamed
    already, but only when its target holds the bytes the journal recorded for it. When
    it does not (a temp file deleted from outside, or a run that lost its lock to another
    one), the write cannot be finished: this raises and the journal stays, rather than
    pass off the old file as the new. A removal that fails (a page held open, a read-only
    file) is logged and left: the next run lists the page again and tries once more.
    Returns the removals that failed."""
    for r in journal['renames']:
        tmp, path, sha = (list(r) + [None])[:3]
        if os.path.exists(tmp):
            replace_file(tmp, path)
        elif sha is None or file_sha(path) != sha:
            raise OSError('%s is gone and %s does not hold what this write saved' % (tmp, path))
    failed = []
    for path in journal.get('removals') or []:
        try:
            if os.path.exists(path):
                os.remove(path)
        except OSError as e:
            failed.append(path)
            log('write: %s not removed (%s: %s); the next run tries again' % (path, type(e).__name__, e))
    try:
        os.remove(journal_path())
    except FileNotFoundError:
        pass  # finished by another run
    return failed


def temp_dirs():
    return [os.path.dirname(STATE), issues_dir(), OUTDIR, os.path.join(OUTDIR, reportpages.DIR)]


def journal_outside(journal):
    """The first entry of a journal that a recovery must not touch, or None. Every target
    and removal must sit inside state/ or digests/ (STATE's folder and OUTDIR), and each
    temp file must be its target's name plus .tmp-<pid>: the journal is read back from
    disk, so it never decides on its own which files a run renames or deletes."""
    roots = [os.path.normcase(os.path.realpath(r)) for r in (os.path.dirname(STATE), OUTDIR)]

    def inside(p):
        if not isinstance(p, str) or not p:
            return False
        rp = os.path.normcase(os.path.realpath(p))
        try:
            return any(rp != root and os.path.commonpath([rp, root]) == root for root in roots)
        except ValueError:  # another drive
            return False
    for r in journal.get('renames') or []:
        tmp, path = r[0], r[1]
        if not (inside(path) and isinstance(tmp, str) and re.fullmatch(re.escape(path) + r'\.tmp-\d+', tmp)):
            return repr(r)
    for p in journal.get('removals') or []:
        if not inside(p):
            return repr(p)
    return None


def recover_commit():
    """At the start of a run that holds the lock: finish a write a stopped run left half
    done, or, with no journal, delete the temp files a run stopped before its journal
    left behind. Only temp files older than LOCK_STALE go: a younger one may belong to a
    run still writing, one this run's lock took over from. Returns (what was finished, or
    None; why it could not be, or None)."""
    jp = journal_path()
    if not os.path.exists(jp):
        stale = time.time() - LOCK_STALE.total_seconds()
        for folder in temp_dirs():
            if os.path.isdir(folder):
                for n in os.listdir(folder):
                    if TEMP_RE.search(n):
                        try:
                            if os.path.getmtime(os.path.join(folder, n)) < stale:
                                os.remove(os.path.join(folder, n))
                        except OSError:
                            pass
        return None, None
    journal = {}
    try:
        with io.open(jp, encoding='utf-8') as f:
            journal = json.load(f)
        bad = journal_outside(journal)
        if bad:
            return None, ('refused an interrupted write: %s names %s, outside state/ and digests/ or not one of '
                          'their temp files, so nothing was renamed or removed. Check that file, then delete it'
                          % (jp, bad))
        finish_commit(journal)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError) as e:
        backup = journal.get('backup') if isinstance(journal, dict) else None
        return None, ('could not finish an interrupted write (%s: %s). %s lists each temp file and the file it '
                      'replaces%s' % (type(e).__name__, e, jp,
                                      '; the files as they were before it are in %s' % backup if backup else ''))
    done = 'finished an interrupted write from %s' % clock_text(journal.get('at'))
    if journal.get('backup'):
        done += '; the files as they were before it are in %s' % journal['backup']
    return done, None


def clock_text(when):
    """'5:02 PM ET' for a UTC time, or the time as given when it cannot be read or the
    time zone data is missing (issue.et_clock)."""
    try:
        return issue.et_clock(when)
    except Exception:
        return str(when)


def et_when(when):
    """'7:30 PM ET on 2026-11-18', with the Eastern date, for a UTC time; the time as given
    when it cannot be read or the time zone data is missing."""
    try:
        t = when if isinstance(when, datetime) else run_time({'at': when})
        return '%s on %s' % (issue.et_clock(t), issue.eastern(t).strftime('%Y-%m-%d'))
    except Exception:
        return str(when)


# --------------------------------------------------------------------- the run lock
#
# A run that may write (a saving run, --replay, --rerender) holds state/run.lock from
# start to end, so a hand run started during the scheduled one writes nothing (the
# afternoon update's plan, section 5.3). Task Scheduler never starts a second copy
# itself (MultipleInstancesPolicy IgnoreNew). The lock is taken over at once when the
# process that holds it is no longer running (a hand run closed or killed), or when its
# start time is more than LOCK_FUTURE ahead of this run's clock; a lock whose process is
# running, or cannot be checked, is taken over once it is older than LOCK_STALE, twice
# the task's 15-minute cap. Before it writes, a run checks the lock is still its own
# (hold_lock), so a run that lost it to a takeover writes nothing.

LOCK_STALE = timedelta(minutes=30)
LOCK_FUTURE = timedelta(minutes=5)


class LostLock(Exception):
    """The run's lock now belongs to another run: it stops before its next write."""


def lock_path():
    return os.path.join(os.path.dirname(STATE), 'run.lock')


def read_lock(now):
    """(start time, process id) of the run holding the lock: the start time in the file,
    or by the file's age when that cannot be read (a run stopped while writing it), with
    no process id then. None when there is no lock."""
    try:
        with io.open(lock_path(), encoding='utf-8') as f:
            held = json.load(f)
        t = datetime.fromisoformat(str(held.get('started') or held.get('at')).replace('Z', '+00:00'))
        pid = held.get('pid')
        return (t if t.tzinfo else t.replace(tzinfo=timezone.utc)), (pid if isinstance(pid, int) else None)
    except FileNotFoundError:
        return None
    except (OSError, ValueError, AttributeError, TypeError):
        try:
            return now - timedelta(seconds=max(0.0, time.time() - os.path.getmtime(lock_path()))), None
        except OSError:
            return None


def pid_alive(pid):
    """True when process pid is running, False when it is not, None when that cannot be
    told. On Windows: OpenProcess with PROCESS_QUERY_LIMITED_INFORMATION, then
    GetExitCodeProcess, which gives STILL_ACTIVE (259) for a running process; never
    os.kill(pid, 0), which on Windows ends the process. Elsewhere None, so the lock's age
    decides."""
    if not isinstance(pid, int) or pid <= 0:
        return None
    if os.name != 'nt':
        return None
    try:
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.WinDLL('kernel32', use_last_error=True)
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        k32.GetExitCodeProcess.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            err = ctypes.get_last_error()
            return False if err == 87 else (True if err == 5 else None)  # no such process; access denied
        try:
            code = wintypes.DWORD()
            if not k32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return None
            return code.value == 259  # STILL_ACTIVE
        finally:
            k32.CloseHandle(handle)
    except (OSError, AttributeError, ValueError):
        return None


def take_lock(now, kind):
    """(the lock record, None, takeover note or None) when this run holds the lock;
    (None, why, None) when another run holds it and it is not to be taken over (above).
    The file is created only if it does not exist, and holds the process id, the start
    time and the kind of run."""
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    mine = {'pid': os.getpid(), 'started': now.isoformat(), 'kind': kind}
    took = None
    for _ in range(3):
        try:
            fd = os.open(lock_path(), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            held = read_lock(now)
            if held is None:
                continue  # released between the two looks
            started, pid = held
            alive = pid_alive(pid) if pid != os.getpid() else True
            if alive is False:
                took = ('took over a lock left at %s by a run that is no longer running (process %s)'
                        % (clock_text(started), pid))
            elif started - now > LOCK_FUTURE:
                took = 'took over a lock dated %s, ahead of this run\'s clock' % clock_text(started)
            elif now - started >= LOCK_STALE:
                took = 'took over a lock left at %s' % clock_text(started)
            else:
                return None, 'another run in progress (it took state/run.lock at %s)' % clock_text(started), None
            try:
                os.remove(lock_path())
            except FileNotFoundError:
                pass
            continue
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(mine, f)
        return mine, None, took
    return None, 'another run in progress (state/run.lock could not be taken)', None


def lock_is_mine(mine):
    try:
        with io.open(lock_path(), encoding='utf-8') as f:
            held = json.load(f)
        return held.get('pid') == mine['pid'] and held.get('started') == mine['started']
    except (OSError, ValueError, AttributeError):
        return False


def hold_lock():
    """Raise LostLock when the run holding the lock (RUN_CTL) has lost it to another run,
    which took it over: called before each write a locked run makes. Does nothing outside
    a locked run (the offline checks call replay() directly)."""
    mine = RUN_CTL['lock']
    if mine and not lock_is_mine(mine):
        try:
            with io.open(lock_path(), encoding='utf-8') as f:
                other = json.load(f)
            whose = 'process %s, started %s' % (other.get('pid'), clock_text(other.get('started')))
        except (OSError, ValueError, AttributeError):
            whose = 'the file is gone or cannot be read'
        raise LostLock('lost the lock: state/run.lock is no longer this run\'s (%s), so it wrote nothing more'
                       % whose)


def release_lock(mine):
    """Remove the lock if it is still this run's: a run that ran past LOCK_STALE may have
    lost it to another."""
    if lock_is_mine(mine):
        try:
            os.remove(lock_path())
        except OSError:
            pass


# ---------------------------------------------------------------- the run log
#
# Each run's entry in seen.json's runs says which kind it was (since 2026-11-18): 'first'
# for a run that made the day's issue, 'turned away' with the reason, 'failed' for a run
# that failed before writing. A run that writes nothing must leave seen.json byte for
# byte, so its entry goes to state/runs-pending.jsonl instead, and the next daily run
# that saves an issue moves those entries into runs, in time order and once each, then
# removes the file (the afternoon update's plan, 12.1 item 1). A replay, which saves
# seen.json for its own log, leaves them for that run.

RUNS_KEPT = 120  # 14 days of two or more runs a day


def pending_path():
    return os.path.join(os.path.dirname(STATE), 'runs-pending.jsonl')


def log_pending(entry):
    """Append a run log entry for a run that writes nothing. A failure is printed: the run
    writes nothing either way."""
    try:
        os.makedirs(os.path.dirname(pending_path()), exist_ok=True)
        with io.open(pending_path(), 'a', encoding='utf-8', newline='\n') as f:
            f.write(json.dumps(entry, ensure_ascii=True, sort_keys=True) + '\n')
    except OSError as e:
        print('run log: this run could not be recorded in %s (%s: %s)' % (pending_path(), type(e).__name__, e),
              file=sys.stderr)


def read_pending():
    if not os.path.exists(pending_path()):
        return []
    out = []
    # errors='replace': a damaged byte spoils its own line, which the guard below skips,
    # never the whole file (log_pending writes ASCII only, so a good line has none)
    with io.open(pending_path(), encoding='utf-8', errors='replace') as f:
        for ln in f.read().splitlines():
            if ln.strip():
                try:
                    out.append(json.loads(ln))
                except ValueError:
                    continue  # a line cut off by a stopped run
    return out


def run_time(r):
    try:
        t = datetime.fromisoformat(str(r.get('at')).replace('Z', '+00:00'))
    except (ValueError, AttributeError):
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def merge_runs(runs, pending):
    """runs with the pending entries placed by their time, each once: an entry already in
    runs (a run stopped after saving seen.json, before removing the file) is not added
    again."""
    out = list(runs)
    for p in sorted(pending, key=lambda r: str(r.get('at') or '')):
        if p in out:
            continue
        t, i = run_time(p), len(out)
        if t is not None:
            while i > 0 and (run_time(out[i - 1]) or t) > t:
                i -= 1
        out.insert(i, p)
    return out


def clear_pending(moved):
    """Remove the pending entries this run moved into seen.json, keeping any written since."""
    try:
        left = [p for p in read_pending() if p not in moved]
        if left:
            write_whole(pending_path(), ''.join(json.dumps(p, ensure_ascii=True, sort_keys=True) + '\n'
                                                for p in left), newline='\n')
        elif os.path.exists(pending_path()):
            os.remove(pending_path())
    except OSError as e:
        print('run log: %s not cleared (%s: %s); its entries are in seen.json and will not be added twice'
              % (pending_path(), type(e).__name__, e), file=sys.stderr)


# ------------------------------------------------- the date flip and the private layer

def after_flip(now):
    """True from the date flip to midnight Eastern time: the UTC date, which names the
    issue, is already tomorrow's while it is still today in ET (7 PM ET in winter, 8 PM
    in summer). A run then writes nothing and its items wait for the next morning (the
    afternoon update's spec, Q3). The 9 AM run (13:00 or 14:00 UTC) never meets it."""
    return issue.eastern(now).date() != now.astimezone(timezone.utc).date()


LAYER_OFF = 'the private research layer is off in this shell'
LAYER_WARNING = 'private research layer off'


def layer_guard(state, env=None):
    """Why a run must not rewrite the pages without the private research layer, or None.

    True when DIGEST_ANALYSIS_DIR is unset or empty while seen.json's layer record says
    the last saving run had the layer on. Every run rewrites the week's daily pages, so a
    hand run from a shell without the variable would strip the desk link and the
    unpublished report chips from all of them. main() refuses an update, --rerender and
    --replay then; a day's first run goes ahead without the layer and logs a warning. A
    state folder that never had the layer (a fresh clone) has no record and is never
    refused, and a variable that names a missing folder is not refused either: the pages
    render without the layer and that is logged, so a moved folder never stops the
    scheduled run."""
    if ((os.environ if env is None else env).get(research.ENV) or '').strip():
        return None
    rec = (state or {}).get('layer') or {}
    if not (isinstance(rec, dict) and rec.get('on')):
        return None
    return ("%s: %s is not set, and state/seen.json says the last saving run had the layer on (%s). Set %s "
            "to the analysis folder, or, to turn the layer off on purpose, remove 'layer' from state/seen.json"
            % (LAYER_OFF, research.ENV, et_when(rec.get('at')), research.ENV))


# ------------------------------------------------------- the problem note on the Desktop
#
# The scheduled task runs pythonw, which prints nowhere, and nothing reads its exit code,
# so a refused or failed run would go unseen (the analyst's choice of 2026-11-18, after the
# daily backup task's own failure file on the Desktop). A saving run that exits 1 or
# fails, and a run in the scheduled morning hours turned away by the lock, add a short
# note to PROBLEM_FILE; the next run that saves an issue deletes it. The offline checks
# point PROBLEM_FILE into their temp folder, so no check touches the real Desktop.

PROBLEM_FILE = os.path.join(os.path.expanduser('~'), 'Desktop', 'Bugatu run problem.txt')
MORNING_HOURS = (8, 12)  # ET, 8:00 to 11:59 AM: the 9:00 AM task, or its late start


def morning_run(now):
    """True for a run in MORNING_HOURS, Eastern time (EST hours when the time zone data
    is missing)."""
    try:
        h = issue.eastern(now).hour
    except Exception:
        h = (now.astimezone(timezone.utc).hour - 5) % 24
    return MORNING_HOURS[0] <= h < MORNING_HOURS[1]


def report_problem(now, what, more='', logged=True):
    """Add a note to PROBLEM_FILE: when, in ET, what happened and where the details are.
    logged=False for a stop before the run log exists (keys.json refused), whose note
    holds the details itself. A note that cannot be written is printed instead."""
    try:
        new = not os.path.exists(PROBLEM_FILE)
        os.makedirs(os.path.dirname(PROBLEM_FILE), exist_ok=True)
        with io.open(PROBLEM_FILE, 'a', encoding='utf-8') as f:
            if new:
                f.write('Bugatu run problem\n\nThe next run that saves an issue deletes this file.\n\n')
            f.write('%s: %s\n' % (et_when(now), what))
            if logged:
                f.write('Details: the run log entry in %s, which the next run that saves an issue moves into '
                        'the runs list in %s.\n' % (pending_path(), STATE))
            if more:
                f.write(more.rstrip() + '\n')
            f.write('\n')
    except OSError as e:
        print('could not write %s (%s: %s)' % (PROBLEM_FILE, type(e).__name__, e), file=sys.stderr)


def clear_problem():
    """Delete PROBLEM_FILE: called once a run has saved its issue."""
    try:
        if os.path.exists(PROBLEM_FILE):
            os.remove(PROBLEM_FILE)
    except OSError as e:
        print('could not delete %s (%s: %s)' % (PROBLEM_FILE, type(e).__name__, e), file=sys.stderr)


# A folder outside the checkout, read from the environment so no path is in the code.
BACKUP_ENV = 'DIGEST_BACKUP_DIR'


def backup_state(dest):
    """Copy every saved issue, stories.json, names.json, seen.json and usage.jsonl to dest.
    state/ is not in git, so without this the run's record exists only in the checkout.
    Returns None, or the error as text: a failed backup never fails the run."""
    try:
        os.makedirs(os.path.join(dest, 'issues'), exist_ok=True)
        if os.path.isdir(issues_dir()):
            for n in sorted(os.listdir(issues_dir())):
                if n.endswith('.json'):
                    shutil.copy2(os.path.join(issues_dir(), n), os.path.join(dest, 'issues', n))
        for p in (STATE, stories_path(), names_path(), usage_path()):
            if os.path.exists(p):
                shutil.copy2(p, os.path.join(dest, os.path.basename(p)))
    except OSError as e:
        return '%s: %s' % (type(e).__name__, e)
    return None


# ------------------------------------------------------------------------- lanes

# A story goes in the first of these lanes that any of its items supports. Supply chain
# comes first because it is a kind of reported attack, not a step on the ladder below
# it: before 2026-11-01 it came after probing, so a supply chain attack whose headline
# said 'hackers exploit' or 'scanning' left the lane, and the outlet's verb decided.
LANE_PRECEDENCE = ['supply', 'exploited', 'probing', 'research', 'new']

# Page order and reader-facing wording, as on the approved mockup. The fourth field
# names the lane a group sits inside: Supply chain is a group of Reported exploitation
# (the analyst, 2026-11-01), since a supply chain attack is a reported attack that
# rarely exploits a flaw.
LANES = [
    ('exploited', 'Reported exploitation',
     'An outlet, vendor, agency or social post reports attacks using the flaw, today or on an earlier day. '
     'Supply chain attacks are grouped below.', None),
    ('supply', 'Supply chain',
     'Attacks through packages, extensions, repositories, build pipelines or stolen tokens, reported by an '
     'outlet, vendor, agency or social post, today or on an earlier day. These rarely exploit a flaw or get a '
     'CVE.', 'exploited'),
    ('probing', 'Attackers probing',
     'Attackers are scanning, probing or trying to exploit it, or a sensor network or honeypot saw '
     'exploitation, and nobody reports a successful attack on a real target yet.', None),
    ('new', 'New flaws',
     'Disclosed or patched, with no outlet, vendor or agency reporting attacks.', None),
    ('research', 'Research and exploit development',
     'Exploit research, exploit modules, competitions, flaws found by researchers or AI tools, and changes '
     'to how flaws are disclosed.', None),
]

# The lanes that report attacks: Reported exploitation and its Supply chain group.
REPORTED = ('exploited', 'supply')


def word_re(w):
    return r'\b%s(?:e?s)?\b' % re.escape(w.lower())


def lane_hits(item, keys):
    """Which lanes one item's own wording supports, plus 'correction'.

    Negations are blanked first, so 'no evidence it has been exploited' supports
    nothing. Probing phrases are blanked before the exploited check, so 'PHP2Shell
    exploitation attempts continue' reads as probing, not as a successful attack.
    'in the wild' with no attack, exploit or flaw word beside it supports nothing
    (drop_bare_wild), and an item naming a benchmark supports Research instead of
    Reported exploitation: The Hacker News's 'Gemini 4 Carbon Leads Benchmarks for
    Finding, Exploiting, and Patching Vulnerabilities' reported no attack (2026-10-30).

    A CISA KEV entry supports no lane (the analyst's decision, 2026-11-01): CISA counts
    attempted exploitation, a honeypot hit included, as exploitation, so a listing does
    not show that anyone was attacked. It shows as a 'KEV' chip instead.
    """
    return set(lane_detail(item, keys))


def blank(m):
    """A blanked match keeps its length, so positions in the text still point at the
    item's own words and the page can quote them."""
    return ' ' * len(m.group(0))


def first_word(b, words):
    """(start, end) of the earliest whole-word match of any of words in b, or None."""
    spans = [m.span() for m in (re.search(word_re(w), b) for w in words) if m]
    return min(spans) if spans else None


def lane_detail(item, keys):
    """{hit: (words, where)} for one item: which lanes its wording supports, the words
    that did it as the item prints them, and whether they are in the headline, the
    summary or a post. lane_hits() is its keys. The page quotes the words, so a wrong
    reason shows at a glance ('Exploiting' in the Gemini benchmark headline). A supply
    chain place read beside its attack word gives both: (words, where, words, where).

    A sensor network's item (feeds.json 'telemetry': GreyNoise, Shadowserver) that
    reports exploitation supports probing, with 'sensor' so the card can say so: its
    sightings come mostly from honeypots, which the analyst ruled out as evidence of
    attacks for CISA KEV, and decided on 2026-11-01 for these feeds too. One exception
    (lanes.telemetry_victim_words): an item naming victims or compromised systems is a
    report of attacks, not a sensor hit, as in Shadowserver's 'Zimbra compromises
    associated with CVE-2026-73570 exploitation are spreading. 274 instances seen
    compromised'.

    A relay feed's post (feeds.json 'relay': Dark Web Informer, which rewrites outlet and
    vendor news) supports no lane: only first-hand sources move a story (the analyst,
    2026-11-12). Its posts still sit on cards and in the Social posts panel. Nor does an X
    post ('mirror'), read through a Nitter instance the project does not run: the
    instance could make the words up, and a lane a post sets is saved with the story
    (the analyst, 2026-11-12, after a security review)."""
    if item.get('kev') or item.get('relay') or item.get('mirror'):
        return {}
    lanes, scope = keys['lanes'], keys['scope']
    # the AI second read found no attack and its quote has no attack word, or only probing
    # or trap words (read_moves): the item reads as it would without its attack and supply
    # chain words, plus the quote's probing words when it was moved to Attackers probing
    moved = item.get('read_no_attack')
    # blob()'s text with a line break between headline and summary, so a pattern that
    # stops at a line (a question) never reaches back into the headline
    text = item['title'] if item.get('headline_only') else '%s\n%s' % (item['title'], item['summary'])
    b = text.lower()
    if len(b) != len(text):  # a character whose lower case is longer: quote from b
        text = b
    pat = scope.get('in_the_wild_needs')
    if pat and not re.search(pat, b):
        b = re.sub(WILD_RE, blank, b)
    measured = has_word(b, lanes.get('research_context', []))
    for p in lanes.get('negation_patterns', []):
        b = re.sub(p, blank, b)
    # 'exploitation' naming the activity in general, not an attack on a flaw: blanked,
    # and the earliest such phrase supports Research (lanes.abstract_patterns)
    abstract = None
    for p in lanes.get('abstract_patterns', []):
        m = re.search(p, b)
        if m and (abstract is None or m.start() < abstract[0]):
            abstract = m.span()
        b = re.sub(p, blank, b)
    head = len(item['title'])
    social = item.get('social')

    def quoted(span):
        where = 'post' if social else ('headline' if span[0] < head else 'summary')
        return text[span[0]:span[1]], where

    def found(words):
        span = first_word(b, words)
        return quoted(span) if span else None

    hits = {}
    spans = supply_spans(b, keys, names_flaw(item, keys))
    if spans:
        # a place and its attack word are both quoted, as (words, where, words, where)
        hits['supply'] = sum((quoted(sp) for sp in spans), ())
    probe = found(lanes['probing'])
    if probe:
        hits['probing'] = probe
        for w in lanes['probing']:
            b = re.sub(word_re(w), blank, b)
    for h, words in (('exploited', scope['exploitation_signals'] + lanes['exploited']),
                     ('research', scope['research_signals'] + lanes['research']),
                     ('correction', lanes['correction'])):
        f = found(words)
        if f:
            hits[h] = f
    if 'exploited' in hits and measured:
        hits.setdefault('research', hits.pop('exploited'))
    if abstract:
        hits.setdefault('research', quoted(abstract))
    if 'exploited' in hits and item.get('telemetry') and not has_word(b, lanes.get('telemetry_victim_words', [])):
        hits['sensor'] = hits.pop('exploited')
        hits.setdefault('probing', hits['sensor'])
    if moved:
        hits.pop('exploited', None)
        hits.pop('supply', None)
        if item.get('read_probing'):
            # moved to Attackers probing on a honeypot or probing phrase in the read's
            # quote (read_moves); its own probing words, if any, still come first
            hits.setdefault('probing', tuple(item['read_probing']))
    return hits


def has_id(key_list, keys):
    """Does a story hold a CVE or advisory id?"""
    return any(key_kind(k, keys) in ('cve', 'id') for k in key_list or [])


def item_hits(it, keys, places=True):
    """lane_hits(), without a supply chain reading that rests on a place and an attack
    word when places is False. That is the case in a story holding a CVE or advisory id:
    a post saying 'PHP2Shell exploit dropped on a GitHub repo, attackers stealing creds'
    beside the PHP2Shell story would otherwise move a flaw's exploitation into the Supply
    chain group (found 2026-11-01 testing the group). A supply chain phrase, 'supply
    chain attack' or 'trojanized', still counts in any story."""
    det = lane_detail(it, keys)
    if not places and len(det.get('supply', ())) == 4:
        det.pop('supply')
    return set(det)


def lane_for(items, keys, places=True):
    """(lane, {lane or 'correction': [sources]}) for a set of items. places: see item_hits."""
    by = {}
    for it in items:
        for h in sorted(item_hits(it, keys, places)):
            if it['source'] not in by.setdefault(h, []):
                by[h].append(it['source'])
    return next((l for l in LANE_PRECEDENCE if l in by), 'new'), by


# joins that rest on a vendor name or a model's grouping rather than a key or product;
# they move a lane only in a story where every item joined that way
SOFT_JOINS = ('loose', 'kev-vendor', 'vendor', 'ai', 'link', 'product-short')


def counted_entries(s):
    """The entries whose wording counts toward a story's lane: the hard joins, or, in a
    story where every item joined softly, the soft ones, but never a 'product-short' join
    (another flaw's news beside a KEV listing). KEV items drop out as seen after their first
    day, so on days 2 to 7 such an item could be a KEV story's only entry; the security
    recheck of 2026-11-23 showed it then moved the lane and saved supply_by."""
    return [e for e in s['entries'] if e['how'] not in SOFT_JOINS] or \
        [e for e in s['entries'] if e['how'] != 'product-short']

# The lane hits that report attackers at work, for an item joining its vendor's attacked
# story (link_stories' vendor_story), and how recent a saved story must be for that.
ATTACK_HITS = frozenset(('exploited', 'supply', 'probing', 'sensor'))
VENDOR_JOIN_DAYS = 14


def attach_posts(stories, matched):
    """Put each social post beside today's stories it matched, as s['posts'], so the
    lane can read it. A post still never opens a story, names one or counts as
    coverage; since 2026-11-01 its wording counts toward the lane like an outlet's. The
    analyst: nothing here verifies an outlet either, so a post reporting exploitation is
    reported exploitation until a report grades it."""
    for s in stories:
        s['posts'] = [p for p, hits in matched if any(sid == s['id'] for sid, _, _ in hits)]


def today_lane(s, keys):
    """A story's lane from this run's items and the posts beside it. Loosely matched
    items count only where every item is loose: a loose Cisco headline about a different
    flaw must not move a keyed story."""
    entries = counted_entries(s)
    return lane_for([e['item'] for e in entries] + list(s.get('posts') or []), keys,
                    places=not has_id(s.get('keys'), keys))


def story_lane(s, keys):
    """A story's lane: this run's items, and exploitation an earlier day's coverage
    reported. A story reported as exploited stays under Reported exploitation when
    today's items do not repeat it; on 2026-10-31 PHP2Shell's only item that day was a
    write-up with no attack wording, after six outlets had reported attacks on Oct 30.
    The earlier outlets are listed under 'exploited_before' with the day each reported it.

    A story reported as a supply chain attack on an earlier day ('supply_by') stays in
    the Supply chain group the same way, listed under 'supply_before': before
    2026-11-01 nothing carried it, so a follow-up with no attack words dropped the story
    to New flaws, no attacks reported, the day after outlets had reported the attack."""
    lane, by = today_lane(s, keys)
    if lane != 'supply' and s.get('supply_by'):
        by['supply_before'] = sorted(s['supply_by'].items(), key=lambda kv: (kv[1], kv[0]))
        lane = 'supply'
    # listed in the Supply chain group too, so its card still names the earlier reports
    if 'exploited' not in by and s.get('exploited_by'):
        by['exploited_before'] = sorted(s['exploited_by'].items(), key=lambda kv: (kv[1], kv[0]))
        if lane not in REPORTED:
            lane = 'exploited'
    return lane, by


def and_list(xs):
    xs = list(xs)
    return xs[0] if len(xs) == 1 else '%s and %s' % (', '.join(xs[:-1]), xs[-1])


def known_feeds(feeds_json):
    """feeds.json's live feeds, then its retired ones: every feed a saved issue may name.
    A feed taken out of the run keeps its kind and trailer in 'retired_feeds', so a replay
    of an earlier day still labels its posts as posts and cuts its advertisement
    (Dark Web Informer's Mastodon feed, retired 2026-12-02)."""
    return [x for x in (feeds_json.get('feeds') or []) + (feeds_json.get('retired_feeds') or [])
            if isinstance(x, dict)]


_SOCIAL = None


def social_sources():
    """The names of the social feeds in feeds.json, live or retired, read once."""
    global _SOCIAL
    if _SOCIAL is None:
        with io.open(os.path.join(HERE, 'feeds.json'), encoding='utf-8') as f:
            _SOCIAL = {x['name'] for x in known_feeds(json.load(f)) if x.get('kind') == 'social'}
    return _SOCIAL


_TRAILERS = None


def feed_trailers():
    """{feed name: compiled pattern} for the feeds, live or retired, whose posts end in an
    advertisement (feeds.json 'trailer'), read once."""
    global _TRAILERS
    if _TRAILERS is None:
        with io.open(os.path.join(HERE, 'feeds.json'), encoding='utf-8') as f:
            _TRAILERS = {x['name']: re.compile(x['trailer'], re.S | re.I)
                         for x in known_feeds(json.load(f)) if x.get('trailer')}
    return _TRAILERS


def strip_trailers(items):
    """Cut a feed's advertisement off the end of each of its posts (feeds.json 'trailer').
    Dark Web Informer ends about half its posts with its sales line ('No delays. No
    guessing. No redactions. ... darkwebinformer.com/pricing ... t.me/...'), which sat on
    the Java4Shell card on 2026-11-18. Run on the saved inputs, so a replay of an earlier
    day cuts it too; the page, the lanes and the second read all read the cut text."""
    cuts = feed_trailers()
    for it in items:
        pat = cuts.get(it.get('source'))
        if pat and it.get('summary'):
            it['summary'] = pat.sub('', it['summary']).rstrip()


def source_label(name, day=''):
    """A source as a lane reason names it: a social feed 'Catalin Cimpanu, Bluesky' as
    'Catalin Cimpanu (Bluesky post)', so a post never reads as an outlet; with a day,
    'Catalin Cimpanu (Bluesky post, Oct 30)' or 'The Record (Oct 30)'."""
    tags = []
    if name in social_sources():
        who, _, platform = name.rpartition(', ')
        name, tags = (who, ['%s post' % platform]) if who else (name, ['post'])
    if day:
        tags.append(iso_label(day))
    return '%s (%s)' % (name, ', '.join(tags)) if tags else name


# Plain words for why an item supports its story's lane, with the words it printed.
LANE_NOTES = {
    'exploited': 'Read as a report of attacks',
    'sensor': "Read as a sensor network's sighting",
    'probing': 'Read as probing',
    'supply': 'Read as a supply chain attack',
    'research': 'Read as research',
}


def lane_note(item, lane, keys):
    """'Read as a report of attacks: 'exploited' in the headline', or None when the item's
    own wording does not support the lane. Quoting the words makes a wrong reason plain
    to anyone reading the page, without opening the article."""
    det = lane_detail(item, keys)
    hit = ('sensor' if 'sensor' in det else 'probing') if lane == 'probing' else lane
    if hit == 'supply' and 'supply' not in det:
        hit = 'exploited'  # an item reporting attacks in a supply chain story says so
    if hit not in det or hit not in LANE_NOTES:
        return None
    v = det[hit]
    if len(v) == 4:  # a supply chain place and its attack word
        quote = ("'%s' and '%s' in the %s" % (v[0], v[2], v[1]) if v[1] == v[3] else
                 "'%s' in the %s and '%s' in the %s" % v)
    else:
        quote = "'%s' in the %s" % v
    return '%s: %s' % (LANE_NOTES[hit], quote)


def lane_evidence(lane, by):
    """Plain-words reasons for a lane, naming the outlets. Rule names never appear.
    A KEV listing is not a reason for any lane; the card's chip shows it. Posts are
    named as posts, and a sensor network's sighting is named as one."""
    out = []
    outlets = lambda h: [source_label(x) for x in by.get(h, [])]
    if lane == 'exploited':
        if outlets('exploited'):
            out.append('Reported as exploited by %s.' % and_list(outlets('exploited')))
        elif by.get('exploited_before'):
            out.append('Reported as exploited earlier by %s.' % and_list(
                source_label(src, day) for src, day in by['exploited_before']))
    elif lane == 'probing':
        sensors = by.get('sensor', [])
        probes = [x for x in by.get('probing', []) if x not in sensors]
        if probes:
            out.append('Scanning or probing reported by %s.' % and_list(source_label(x) for x in probes))
        if sensors:
            one = len(sensors) == 1
            out.append('Exploitation reported by %s, %s whose sightings come mostly from honeypots, so %s as '
                       'attackers trying.' % (and_list(source_label(x) for x in sensors),
                                              'a sensor network' if one else 'sensor networks',
                                              'it reads' if one else 'they read'))
    elif lane == 'supply':
        if outlets('supply'):
            out.append('Supply chain attack reported by %s.' % and_list(outlets('supply')))
        elif by.get('supply_before'):
            out.append('Reported as a supply chain attack earlier by %s.' % and_list(
                source_label(src, day) for src, day in by['supply_before']))
        also = [x for x in by.get('exploited', []) if x not in by.get('supply', [])]
        if also:
            out.append('Reported as exploited by %s.' % and_list(source_label(x) for x in also))
        elif by.get('exploited_before'):
            out.append('Reported as exploited earlier by %s.' % and_list(
                source_label(src, day) for src, day in by['exploited_before']))
    elif lane == 'research':
        out.append('Covered as research by %s.' % and_list(outlets('research')))
    if by.get('correction'):
        out.append('Includes a correction or retraction, from %s.' % and_list(by['correction']))
    return out


# --------------------------------------------------------------------- issue data

def day_label(d):
    return '%s %d' % (d.strftime('%b'), d.day)


def span_label(dates):
    """'Oct 28', 'Oct 25 to 28', or 'Sep 30 to Oct 2'."""
    dates = sorted(d for d in dates if d)
    if not dates:
        return ''
    a, b = dates[0], dates[-1]
    if a.date() == b.date():
        return day_label(a)
    if a.month == b.month:
        return '%s to %d' % (day_label(a), b.day)
    return '%s to %s' % (day_label(a), day_label(b))


def iso_label(s):
    """'2026-10-26' as 'Oct 26'; anything unparseable as given."""
    d = parse_date(s or '')
    return day_label(d) if d else (s or '')


def item_row(it, notes=(), meta=''):
    return {'source': it['source'], 'date': day_label(it['published']) if it['published'] else 'date not given',
            'title': it['title'], 'link': it['link'], 'notes': list(notes), 'meta': meta}


def card_item(it, notes):
    """A headline row on a card, plus the feed text and publish time its summary is
    drafted from and checked against. Saved, so the week in brief can use them."""
    # a headline_only feed's summary is other stories, so the AI summary never sees it
    return dict(item_row(it, notes), summary='' if it.get('headline_only') else it['summary'],
                published=it['published'].isoformat() if it['published'] else '')


def entry_notes(e, s, also):
    """Plain-words notes on how an item joined a story. Rule names never appear."""
    notes = []
    if e['how'] in ('product', 'product-short'):
        notes.append('Matched on the product name %s' % e['match'])
    elif e['how'] == 'loose' and not s['keys'][0].startswith('vendor:'):
        # in a story grouped by vendor every item is loose, and the card says so once
        notes.append('Loosely matched on %s' % e['match'])
    elif e['how'] == 'kev-vendor':
        notes.append("Matched on CISA's KEV entry for %s" % e['match'])
    elif e['how'] == 'vendor':
        notes.append("Matched on the vendor %s: no id, reports attackers at work, and this is %s's only attacked story"
                     % (e['match'], e['match']))
    elif e['how'] == 'key' and e['where'] == 'summary':
        notes.append('%s in the summary' % e['match'])
    elif e['how'] == 'key' and e['where'] == 'article':
        notes.append('%s from the article text' % e['match'])
    elif e['how'] == 'link' and e.get('original'):
        notes.append('Original report')
    for t in also.get(id(e['item']), []):
        if t != s['title']:
            notes.append('Also in %s' % t)
    return notes


def post_row(p, on=(), notes=()):
    """A social post as the page shows it: author feed, date, the text as written, and
    the stories it sits beside when it is not on their card ([title, anchor or '']).
    notes says when its words put its story in the lane."""
    row = {'source': p['source'], 'date': day_label(p['published']) if p['published'] else 'date not given',
           'text': p['summary'] or '(no text in the feed)', 'link': p['link'], 'on': [list(o) for o in on],
           'published': p['published'].isoformat() if p['published'] else '', 'notes': list(notes)}
    if p.get('quoting'):
        # an X post quoting another: shown as its author and link, never its words
        row['quoting'] = dict(p['quoting'])
    if p.get('relay'):
        # a relay feed's post (Dark Web Informer): the AI summary never cites it and the
        # weekly page never counts it (the analyst, 2026-11-12)
        row['relay'] = True
    if p.get('mirror'):
        # an X post read through a Nitter instance: the AI summary never cites it, and the
        # page links the addresses in its text only when a second instance served the
        # same post (issue.post; the security review, 2026-12-02)
        row['mirror'] = True
        if p.get('agreed'):
            row['agreed'] = True
    if p.get('ai_match'):
        # matched by an AI grouping (the posts trial, 2026-11-17): the AI summary never
        # cites it and the weekly page never counts it
        row['ai_match'] = {'terms': list(p['ai_match']['terms'])}
    return row


def left_out_counts(posts):
    """[{'source', 'count'}] for left-out posts from feeds whose left-out posts are counted,
    not printed (feeds.json 'left_out': 'count'; the analyst, 2026-11-12): every X feed and
    Dark Web Informer, which post mostly breach claims, ads and personal posts."""
    n = {}
    for p in posts:
        n[p['source']] = n.get(p['source'], 0) + 1
    return [{'source': s, 'count': n[s]} for s in sorted(n)]


def learned_line(l):
    how = ('which named it beside %s' % l['match'] if l['via'] == 'key'
           else 'in an item naming %s' % l['match'])
    return '%s linked to this story by %s on %s, %s.' % (l['key'], l['source'], iso_label(l['date']), how)


def held_kev(rec):
    """The KEV listings of a story or saved story record whose CVE it holds. A saved record
    also carries any listing parked by the orphan hand-back in link_stories, whose CVE it
    does not hold, so a reader of saved records that wants the story's own listings reads
    these (code recheck of the first-run follow-up, 2026-11-29)."""
    have = {k.upper() for k in rec.get('keys') or []}
    return [x for x in rec.get('kev') or [] if x.get('cve', '').upper() in have]


def card_learned(s):
    """The card's 'linked to this story' lines, for the learned keys story s still holds.
    The clean-up on load takes a stray key off a story, but while no story with an item
    that day holds it, its KEV listing goes back with its learned record so the next run
    tries again; the card printed 'CVE-2026-123039 linked to this story' beside a page that
    put the CVE on no story (first-run check of names P2, finding H1, 2026-11-29)."""
    held = {k.lower() for k in s['keys']}
    return [learned_line(l) for l in s['learned_before'] + s['learned'] if l.get('key', '').lower() in held]


def known_entries(s, keys):
    """The listed flaw names story s holds with at least one of their ids, sorted by name:
    the names its card's Known as line gives (the bind's rule, so the two agree)."""
    held = {k.lower() for k in s['keys']}
    return [e for e in sorted(name_entries(keys), key=lambda e: e['name'].lower())
            if e['kind'] != 'attack' and e.get('ids') and e['name'].lower() in held
            and any(i.lower() in held for i in e['ids'])]


def card_aliases(s, keys):
    """The card's 'Also called' names: the names story s holds other than its title and
    other than those its Known as line gives, which sits just above with where the name
    came from (self-review of the first-run follow-up, 2026-11-29: a card titled Linux
    Kernel printed 'Known as Fragnesia' and then 'Also called Fragnesia')."""
    known = {e['name'].lower() for e in known_entries(s, keys)}
    return [k for k in s['keys'] if key_kind(k, keys) == 'name' and k != s['title'] and k.lower() not in known]


def known_as_line(s, keys, now):
    """The card's 'Known as' line for the listed flaw names a story holds with at least
    one of their ids (the bind's rule, so the two agree), or '': 'Known as Fragnesia:
    named by William Bowling (Zellic), May 13 (from the analyst's names list)'. It says
    where a name the card may never print came from."""
    out = []
    for e in known_entries(s, keys):
        said = []
        if e.get('named_by'):
            said.append('named by %s' % e['named_by'])
        when = named_on(e.get('first_named'), now)
        if when:
            said.append(when if said else 'first named %s' % when)
        out.append('Known as %s%s (from the analyst\'s names list)' % (e['name'], ': ' + ', '.join(said) if said else ''))
    return '; '.join(out)


def named_on(day, now):
    """'May 13' for '2026-05-13' in the current year, 'Dec 4, 2025' in another; 'March'
    for a month alone in the current year, 'December 2025' in another; '' for nothing
    readable."""
    if not isinstance(day, str):
        return ''
    try:
        t = datetime.strptime(day, '%Y-%m-%d')
        label = '%s %d' % (t.strftime('%b'), t.day)
        return label if t.year == now.year else '%s, %d' % (label, t.year)
    except ValueError:
        pass
    try:
        t = datetime.strptime(day, '%Y-%m')
    except ValueError:
        return ''
    return t.strftime('%B') if t.year == now.year else '%s %d' % (t.strftime('%B'), t.year)


def kev_only(s):
    return all(e['item'].get('kev') for e in s['entries'])


# The words a KEV flaw name can open with that name a weakness, not a product, so a roll-up
# headline is never read as naming an entry on them: 'Improper Authentication', 'Code
# Injection', 'Use-After-Free'.
WEAKNESS_WORDS = frozenset(
    'improper incorrect missing use unrestricted uncontrolled code command os sql cross path deserialization out heap '
    'stack integer buffer server authentication insufficient exposure type null race privilege remote arbitrary '
    'information directory memory unspecified multiple access hard cleartext external xml reliance protection double '
    'untrusted file unauthenticated authorization session open link'.split())
PRODUCT_FORM_WORDS = frozenset('appliance appliances firmware series switch switches software device devices multiple '
                               'product products version versions security server servers gateway gateways '
                               'manager platform'.split())


def rollup_names_kev(title, rec):
    """Does a patch roll-up's headline name a KEV entry: its vendor, and a word of its
    product or the word its flaw name opens with? The shadow review of 2026-11-16 found
    the Outlook zero-day (CVE-2026-124194, KEV's Microsoft 'Office', 'Outlook Missing User
    Interaction ...') listed as 'no coverage' all week while BleepingComputer's
    'Microsoft November 2026 Patch Tuesday fixes 1,235 flaws, Outlook zero-day' and The
    Hacker News's roll-up named it; neither says 'Office'. Over the issues saved Nov 2 to
    17 the rule matched those two headlines and nothing else. Every word of the vendor
    must be in the headline, and generic product words do not count: 'check the 3
    security zero-days' is not Check Point's 'Quantum Security Gateways' (code review,
    2026-11-17)."""
    words = lambda s: re.sub(r'[^a-z0-9]+', ' ', (s or '').lower()).split()
    t = set(words(title))
    vend = set(words(rec.get('vendor')))
    if not vend or not vend <= t:
        return False
    prod = {w for w in words(rec.get('product')) if w not in vend and w not in PRODUCT_FORM_WORDS and len(w) > 2}
    short = rec.get('name') or ''
    for pre in sorted({'%s %s' % (rec.get('vendor', ''), rec.get('product', '')), rec.get('product', ''),
                       rec.get('vendor', '')}, key=len, reverse=True):
        if pre.strip() and short.lower().startswith(pre.lower() + ' '):
            short = short[len(pre):].strip()
            break
    prod |= {w for w in words(short)[:1] if w not in WEAKNESS_WORDS and w not in vend and len(w) > 2}
    return bool(prod & t)


def id_meta(s, keys):
    ids = [k for k in s['keys'] if key_kind(k, keys) in ('cve', 'id')]
    return ' · '.join(ids) if ids else issue.NO_ID_ITEM


def feed_state_short(h, now):
    """A feed's state in a few words, for the Sources panel."""
    if h['error']:
        return 'did not load'
    if not h['items']:
        since = h.get('empty_since')
        if since and now - since >= timedelta(days=ABANDONED_AFTER_DAYS):
            return 'possibly abandoned'
        return 'empty feed'
    if h['new']:
        s = '%d new' % h['new']
    elif h['newest']:
        s = 'quiet since %s' % day_label(h['newest'])
    else:
        s = 'quiet'
    s += ', read leniently' if h['lenient'] else ''
    if h.get('via'):
        s += ', via %s' % h['via']
    if h.get('gap'):
        s += ', may have missed posts since the last run'
    return s


def kev_panel(kev_items, saved, stories):
    """KEV entries added in the window, each marked covered or not.

    Covered means a story holding the CVE has an item from anywhere but CISA, today or
    on an earlier day, so it reads the saved story state rather than this run's items.
    """
    here = {k.upper(): s['id'] for s in stories if not (s['is_new'] and kev_only(s)) for k in s['keys']}
    rows = []
    for it in kev_items:
        k = it['kev']
        holds = [rec for rec in saved.values() if k['cve'] in [x.upper() for x in rec.get('keys', [])]]
        others = [(u, rec) for rec in holds for u in rec.get('seen', {})
                  if not u.startswith(KEV_PAGE.split('?')[0].lower())]
        # covered only by a Metasploit Wrap Up (story_state's 'modules'), which opens no
        # story, or named only in a patch roll-up's headline (its 'rollups'), which is not
        # coverage either: covered, and the panel says where (since 2026-11-17)
        via = ('story' if any(u not in (rec.get('modules') or {}) for u, rec in others) else
               'module' if others else
               'rollup' if any(rec.get('rollups') for rec in holds) else None)
        covered = bool(via)
        # CISA names read 'Linux Kernel Missing Initialization of a Variable Vulnerability';
        # the product is printed beside it, so keep only the flaw
        name = k.get('name', '')
        for pre in sorted({'%s %s' % (k['vendor'], k['product']), k['product'], k['vendor']}, key=len, reverse=True):
            if pre.strip() and name.lower().startswith(pre.lower() + ' '):
                name = name[len(pre):].strip()
                break
        name = re.sub(r'\s+Vulnerabilit(?:y|ies)$', '', name)
        rows.append({'date': iso_label(k['date_added']), 'added': k['date_added'], 'cve': k['cve'],
                     # 'Collabora Online' and 'PHP' already carry their vendor's name
                     'product': k['product'] if k['product'].lower().startswith(k['vendor'].lower())
                     or k['vendor'].lower().startswith(k['product'].lower())
                     else ' '.join(x for x in (k['vendor'], k['product']) if x),
                     'name': name, 'covered': covered, 'via': via, 'story': here.get(k['cve'])})
    rows.sort(key=lambda r: (r['added'], r['cve']), reverse=True)
    return rows


def kev_chip_date(s, keys, catalog=None, now=None):
    """The earliest KEV listing date among a story's CVEs, as 'Oct 16', or ''. With now,
    a listing from another year carries its year, 'Oct 16, 2023', so a 2023 listing
    does not read as last month (Cisco IOS XE's CVE-2023-20198 on the 2026-11-06 page).

    Read from the whole catalog when the run has it, so a CVE CISA listed before the
    run's window still gets its chip: the Rapid7 BeyondTrust Remote Support row on the
    2026-10-31 page (CVE-2026-102764, listed Oct 16) had none."""
    dates = [k['date_added'] for k in s['kev'] if k.get('date_added')]
    for k in s['keys']:
        if key_kind(k, keys) == 'cve':
            rec = (catalog or {}).get(k.upper())
            if rec and rec.get('date_added'):
                dates.append(rec['date_added'])
    if not dates:
        return ''
    first = min(dates)
    if now is not None and first[:4] != now.strftime('%Y') and re.match(r'\d{4}-', first):
        return '%s, %s' % (iso_label(first), first[:4])
    return iso_label(first)


def issue_data(stories, unkeyed, left_out, kev_items, saved, health, errors, now, window, nfeeds, keys,
               social=None, catalog=None):
    """Everything the issue pages show, as plain JSON-ready data.

    Saved per day, so the weekly issue is built from the daily ones and a page can be
    re-rendered without fetching. Nothing here is a score: counts are coverage facts.

    catalog is the whole KEV catalog by CVE, for the 'KEV' chips.

    social is link_social's result. A post goes on the card of each story it matched;
    a post whose stories have no card today, and an in-scope post no story claims, go
    in the social panel; the rest are listed on the Left out page.
    """
    matched, s_unlinked, s_left = social or ([], [], [])
    posts_for = {}
    for p, hits in matched:
        for sid, _, _ in hits:
            posts_for.setdefault(sid, []).append(p)
    # posts an AI grouping put on its card (the posts trial, 2026-11-17): shown only
    for s in stories:
        for p in s.get('ai_posts') or []:
            posts_for.setdefault(s['id'], []).append(p)
    also = {}
    for s in stories:
        for e in s['entries']:
            also.setdefault(id(e['item']), []).append(s['title'])
    lanes = {k: dict({'key': k, 'name': n, 'rule': r, 'cards': [], 'compact': [], 'rollups': []},
                     **({'group_of': g} if g else {}))
             for k, n, r, g in LANES}
    shown, kev_alone, kev_module, kev_rollup, carded, rowed = set(), 0, 0, 0, set(), set()
    modules = [i for i in left_out if i['why'] == MODULE_ROLLUP]
    mods = module_cves(modules)
    rollups = [i for i in left_out if i['why'] == 'patch roll-up']
    for s in stories:
        if s['is_new'] and kev_only(s):
            # listed only in the KEV panel: 'no coverage', or covered by this run's
            # wrap-up, whose Research row lists the CVE (story_state saves it in 'seen'),
            # or named by this run's patch roll-up (saved in 'rollups')
            if mods & {k.upper() for k in s['keys']}:
                kev_module += len(s['entries'])
            elif any(rollup_names_kev(r['title'], k) for r in rollups for k in s['kev']):
                kev_rollup += len(s['entries'])
            else:
                kev_alone += len(s['entries'])
            continue
        its = [e['item'] for e in s['entries']]
        shown |= {id(i) for i in its}
        lane, by = story_lane(s, keys)
        # the items today_lane counted, and the words that put each in the lane
        counted = {id(e['item']) for e in counted_entries(s)}
        why = lambda it: ([n] if id(it) in counted and (n := lane_note(it, lane, keys)) else [])
        kev_added = kev_chip_date(s, keys, catalog, now)
        first = parse_date(s['first_seen'] or '')
        since = ''
        if not s['is_new'] and first and first.date() < min((i['published'] or now) for i in its).date():
            since = 'In coverage since %s' % day_label(first)
        if len(its) == 1:
            e = s['entries'][0]
            meta = id_meta(s, keys)
            # the date is the chip's hover text and in the KEV panel; the row says
            # only 'KEV', like the chip (the analyst's call, 2026-11-01)
            if kev_added:
                meta = 'KEV · %s' % meta
            if since:
                meta = '%s · %s' % (since, meta)
            # a row shows no reason line, so when a post or an earlier day put it in its
            # lane rather than its own words, the reason goes in its notes
            reason = why(e['item']) or (lane_evidence(lane, by) if lane != 'new' else [])
            if s.get('first_post'):
                reason = reason + [first_post_line(s['first_post'])]
            lanes[lane]['compact'].append(dict(item_row(e['item'], entry_notes(e, s, also) + reason, meta),
                                               story=s['id'],
                                               name=s['title'],
                                               ids=[k for k in s['keys'] if key_kind(k, keys) in ('cve', 'id')],
                                               kev='KEV, added %s' % kev_added if kev_added else ''))
            rowed.add(s['id'])
            continue
        srcs = sorted({i['source'] for i in its})
        evidence = lane_evidence(lane, by)
        if s['keys'] and key_kind(s['keys'][0], keys) == 'vendor':
            evidence.append('Grouped by vendor and product only, so read the headlines.')
        if s.get('ai_terms'):
            evidence.append('Grouped by AI on shared terms: %s. Read the headlines.' % ', '.join(s['ai_terms']))
        if s.get('link_how'):
            evidence.append(link_label(s))
        posts = sorted(posts_for.get(s['id'], []), key=lambda p: p['published'] or now, reverse=True)
        counts = '%d items · %d source%s · %s' % (len(its), len(srcs), '' if len(srcs) == 1 else 's',
                                                 span_label(i['published'] for i in its))
        if posts:
            counts += ' · %d social post%s' % (len(posts), '' if len(posts) == 1 else 's')
        carded.add(s['id'])
        lanes[lane]['cards'].append({
            'id': s['id'], 'title': s['title'], 'status': 'new' if s['is_new'] else 'updated',
            'kev': 'KEV, added %s' % kev_added if kev_added else '',
            'ids': [k for k in s['keys'] if key_kind(k, keys) in ('cve', 'id')],
            'aliases': card_aliases(s, keys),
            'counts': counts,
            'since': since, 'evidence': evidence,
            'learned': card_learned(s),
            'items': [card_item(e['item'], entry_notes(e, s, also) + why(e['item'])) for e in s['entries']],
            'social': [post_row(p, notes=[ai_match_note(p)] if p.get('ai_match') else
                                [n] if (n := lane_note(p, lane, keys)) else []) for p in posts],
        })
        if s.get('ai_terms'):
            # the weekly page falls back to them when an AI card's title is not one name
            # for the week (issue.build_weekly), and marks the row as grouped by AI
            lanes[lane]['cards'][-1]['ai_terms'] = list(s['ai_terms'])
        if s.get('link_how'):
            # the weekly page marks the row and keeps the report's headline as its title
            lanes[lane]['cards'][-1]['link_how'] = s['link_how']
        if s.get('first_post'):
            lanes[lane]['cards'][-1]['first_post'] = {'text': first_post_line(s['first_post']),
                                                     'link': s['first_post']['link']}
        known_as = known_as_line(s, keys, now)
        if known_as:
            # only when there is one, so cards with no curated name keep their shape
            lanes[lane]['cards'][-1]['known_as'] = known_as
        if s.get('name_conflicts'):
            # only when there is one (spec S3.7, names P4)
            lanes[lane]['cards'][-1]['conflict'] = '. '.join(s['name_conflicts'])
    for it in unkeyed:
        lane, _ = lane_for([it], keys)
        note = lane_note(it, lane, keys)
        lanes[lane]['compact'].append(dict(item_row(it, [note] if note else [],
                                                    issue.NO_ID_ITEM + ', not linked to a story'), story=None,
                                           ids=[], kev=''))
    lanes['new']['rollups'] = [item_row(i) for i in sorted(rollups, key=lambda i: i['published'] or now, reverse=True)]
    # A Metasploit Wrap Up is one row under Research listing its CVE ids, never a story
    # per id (the analyst, 2026-11-02: the Oct 23 one made seven rows under New flaws)
    for i in modules:
        note, ids = lane_note(i, 'research', keys), cves_in(i)
        lanes['research']['compact'].append(dict(item_row(i, [note] if note else [],
                                                          ' · '.join(ids) or issue.NO_ID_ITEM),
                                                 story=None, ids=ids, kev=''))
    for ln in lanes.values():
        ln['compact'].sort(key=lambda r: (r['date'] == 'date not given', r['title']))
    order = {s['id']: n for n, s in enumerate(stories)}
    for ln in lanes.values():
        ln['cards'].sort(key=lambda c: order[c['id']])
    reasons = {}
    for i in left_out:
        if i['why'] not in ('patch roll-up', MODULE_ROLLUP):
            reasons.setdefault(i['why'], []).append(i)
    panel = []
    for p, hits in matched:
        if not any(sid in carded for sid, _, _ in hits):
            panel.append(post_row(p, [(title, sid if sid in rowed else '') for sid, title, _ in hits]))
    # a post an AI grouping matched (the posts trial): on its card when the card is shown,
    # else in the panel naming the one article it matched
    on_ai_cards = 0
    for p in s_unlinked:
        m = p.get('ai_match') or {}
        if m.get('card') in carded:
            on_ai_cards += 1
        elif m.get('item'):
            panel.append(post_row(p, [(m['item'], '')], [ai_match_note(p)]))
        else:
            # no match, or its AI card is not shown today
            panel.append(post_row(p, notes=[ai_match_note(p)] if m else []))
    panel.sort(key=lambda r: r['published'], reverse=True)
    triage = triage_ids(stories, mods)
    labels = [('agency', 'Agencies'), ('news', 'News'), ('research', 'Research and vendor teams'),
              ('social', 'Social')]
    known = {k for k, _ in labels}
    sources = []
    for kind, label in labels + [(None, 'Other')]:
        rows = [h for h in health or [] if h['kind'] == kind or (kind is None and h['kind'] not in known)]
        if rows:
            sources.append({'kind': label, 'feeds': [
                {'name': h['name'], 'state': feed_state_short(h, now), 'error': h['error'] or ''} for h in rows]})
    start = now - timedelta(days=window) if window else None
    return {
        'date': now.strftime('%Y-%m-%d'),
        'kicker': '%s · %s' % (now.strftime('%a %d %b %Y').upper(),
                               span_label([start, now]).upper() if start else 'ALL ITEMS IN THE FEEDS'),
        'generated': now.strftime('%Y-%m-%d %H:%M UTC'),
        'window_days': window,
        'lanes': [lanes[k[0]] for k in LANES],
        'kev': kev_panel(kev_items, saved, stories),
        'triage': triage,
        'triage_posts': post_only_ids(panel + [p for ln in lanes.values() for c in ln['cards']
                                               for p in c.get('social') or []], triage),
        'sources': sources,
        'failed': [{'name': k, 'error': v} for k, v in sorted(errors.items())],
        'counts': {
            'feeds': nfeeds, 'loaded': nfeeds - len(errors),
            'items': len(shown) + kev_alone + kev_module + kev_rollup + len(unkeyed) + len(left_out),
            'in_stories': len(shown), 'stories': sum(len(l['cards']) + sum(1 for r in l['compact'] if r['story'])
                                                     for l in lanes.values()),
            'kev_alone': kev_alone, 'kev_module': kev_module, 'kev_rollup': kev_rollup, 'unkeyed': len(unkeyed), 'rollups': len(rollups), 'modules': len(modules),
            'left_out': len(left_out) - len(rollups) - len(modules),
            # posts, kept apart so the news counts above still add up to 'items'
            'social': dict({'posts': len(matched) + len(s_unlinked) + len(s_left),
                            'on_cards': len(matched) - sum(1 for p, h in matched if not any(x in carded for x, _, _ in h))
                            + on_ai_cards,
                            'panel': len(panel), 'left_out': len(s_left)},
                           # the posts trial's count, only on days with a match
                           **({'ai_matched': n} if (n := sum(1 for p in s_unlinked if p.get('ai_match'))) else {})),
        },
        'social': panel,
        'social_left_out': [post_row(p) for p in sorted(s_left, key=lambda p: (p['source'], p['published'] or now))
                            if not p.get('count_only')],
        'social_left_out_counts': left_out_counts([p for p in s_left if p.get('count_only')]),
        'queue': [item_row(i) for i in sorted(unkeyed, key=lambda x: (x['source'], x['title']))],
        'left_out': [{'reason': why[0].upper() + why[1:], 'items': [
            item_row(i) for i in sorted(reasons[why], key=lambda x: (x['source'], x['title']))]}
            for why in sorted(reasons, key=lambda r: (-len(reasons[r]), r))],
    }


INPUTS_VERSION = 1


def item_json(it):
    """An item as saved in an issue's inputs: the same dict, its date as ISO text."""
    d = dict(it)
    d['published'] = it['published'].isoformat() if it.get('published') else None
    return d


def item_back(d):
    """An item read back from an issue's inputs."""
    it = dict(d)
    it['published'] = datetime.fromisoformat(d['published']) if d.get('published') else None
    return it


def health_json(h):
    return dict(h, newest=h['newest'].isoformat() if h.get('newest') else None,
                empty_since=h['empty_since'].isoformat() if h.get('empty_since') else None)


def health_back(h):
    return dict(h, newest=parse_date(h.get('newest') or ''), empty_since=parse_date(h.get('empty_since') or ''))


def prior_cves(prior):
    """The CVE ids a story state's stories hold."""
    return {k.upper() for rec in (prior or {}).values() for k in rec.get('keys', []) if CVE_RE.fullmatch(k)}


def input_cves(items, kev_items, prior, article=None):
    """The CVE ids a run's rules can read: its saved stories', its items', its KEV
    entries' and the ones read from article text (article_ids)."""
    cves = prior_cves(prior)
    for it in items + kev_items:
        cves.update(cves_in(it))
        if it.get('kev'):
            cves.add(it['kev']['cve'].upper())
    cves.update(r['cve'] for r in (article or {}).values() if r.get('cve'))
    return cves


def item_link_key(it):
    return it.get('key') or normalize_url(it['link'])


ARTICLE_LEAD = 1000    # characters of article text the id must first appear within


def article_cve(text):
    """The CVE an article is about, read from its text: the id it names first, when it
    names it in its opening ARTICLE_LEAD characters and names no other id as often.
    None otherwise.

    Articles about a new flaw often list the vendor's earlier ones: SecurityWeek's
    Chrome zero-day piece of 2026-11-10 names eight CVEs, the new one first and three
    times, the seven older ones once each. A tie, or a later id named more often, gives
    nothing rather than a guess. The opening matters for articles that never give the
    flaw's id: The Hacker News's 'Synology NAS Devices Targeted in Ransomware Attacks
    Exploiting Patched DSM Flaw' (2026-11-03) names one CVE, a QNAP flaw an older
    campaign used, 2,369 characters in. The three Chrome articles named theirs within
    the first 300."""
    ms = list(CVE_RE.finditer(text or ''))
    if not ms or ms[0].start() > ARTICLE_LEAD:
        return None
    found = ['CVE-%s-%s' % (m.group(1), m.group(2)) for m in ms]
    counts = {}
    for c in found:
        counts[c] = counts.get(c, 0) + 1
    first = found[0]
    if any(n >= counts[first] for c, n in counts.items() if c != first):
        return None
    return first


ARTICLE_NONE = 'the article names no one CVE first, early and most often'
ARTICLE_SPLIT = "the story's articles name different CVEs"


def article_ids(items, keys, prior, now, fetcher=None, log=print, known=None):
    """{item link key: {'cve': id} or {'why': reason}} for the items of stories grouped
    by vendor and product alone, read from their article pages.

    On 2026-11-10 BleepingComputer, SecurityWeek and The Register all covered the eighth
    Chrome zero-day of the year, and the card read 'No CVE id in coverage': none of the
    three feed summaries named CVE-2026-125350, though all three articles did. The next
    day The Hacker News and CISA's KEV entry opened the CVE's own story, and the three
    stayed on a vendor card beside it, since stories never merge.

    So the rules are run once without these ids, every new item of a story whose first
    key is a vendor key has its page fetched, and each article gives the CVE it names
    first and most often (article_cve). When the story's articles that give an id do not
    all give the same one, none of them keys. The real run then keys each item on its id
    the way it keys on an id in the summary, and the card says it came from the article
    text. Fetched here, before the build, and saved in the run's inputs, so a replay
    reads the same ids and fetches nothing. A failed fetch costs the item its id only.

    An item no story holds that reports attacks or probing is read the same way, as a
    group of one. On 2026-11-10 and 11 BleepingComputer and SecurityWeek reported
    Barracuda confirming attacks on its Email Security Gateway with no CVE id in either
    feed summary, so both sat as rows under Reported exploitation while the flaws' own
    story stayed under New flaws, its only attack signal a KEV listing. SecurityWeek's
    article names CVE-2026-116606 first, and with it the row joins that story on its id
    and its wording moves the story.

    known is an earlier run's reading for the same day (the afternoon update passes the
    first edition's saved article_ids): an item it covers is not fetched again, and its
    page's id, or the reason it gave none, is read from there. Each group's verdict is
    still worked out again over the whole group, since a group can gain items."""
    fetcher = fetcher or load_body
    known = known or {}
    groups = []
    stories, unlinked = link_run(copy.deepcopy(items), keys, prior, now)[:2]
    for s in stories:
        if s['keys'] and s['keys'][0].startswith('vendor:'):
            its = [e['item'] for e in s['entries'] if not e['item'].get('kev') and not cves_in(e['item'])]
            if its:
                groups.append(its)
    groups += [[it] for it in unlinked
               if not it.get('kev') and not cves_in(it) and lane_hits(it, keys) & ATTACK_HITS]
    want = {}
    for g in groups:
        for it in g:
            want.setdefault(item_link_key(it), it)
    if not want:
        return {}
    fetch = {k: it for k, it in want.items() if k not in known}
    with ThreadPoolExecutor(max_workers=8) as pool:
        bodies = dict(zip(fetch, pool.map(fetcher, fetch.values())))
    out = {}
    for g in groups:
        rec = {}
        for it in g:
            k = item_link_key(it)
            if k in known:
                # the page's own reading: a split group's item keeps the id it named
                c = known[k].get('cve') or known[k].get('named')
                rec[k] = {'cve': c} if c else {'why': known[k].get('why') or ARTICLE_NONE}
                continue
            text, why = bodies[k]
            c = None if why else article_cve(text)
            rec[k] = {'cve': c} if c else {'why': why or ARTICLE_NONE}
        if len({r['cve'] for r in rec.values() if r.get('cve')}) > 1:
            rec = {k: {'why': ARTICLE_SPLIT, 'named': r['cve']} if r.get('cve') else r for k, r in rec.items()}
        out.update(rec)
    got = sum(1 for r in out.values() if r.get('cve'))
    reused = sum(1 for k in out if k in known)
    log('article ids: %d page(s) read for items with no id, %d gave one%s' % (
        len(out) - reused, got, ', %d more read earlier the same day' % reused if reused else ''))
    return out


def add_article_ids(inputs, article, catalog):
    """Save article_ids' reading in a run's inputs, with the KEV records of the CVEs it
    found, which run_inputs could not know to keep."""
    inputs['article_ids'] = json.loads(json.dumps(article, ensure_ascii=False))
    for c in sorted({r['cve'] for r in article.values() if r.get('cve')}):
        if c in (catalog or {}):
            inputs['catalog'][c] = json.loads(json.dumps(catalog[c], ensure_ascii=False))


# ------------------------------------------------------------------- the link match
# On 2026-11-17 Google Threat Intelligence Group's AI Threat Tracker and BleepingComputer's
# article on it sat as two rows: their feed text shared only 'Google', which no rule keys
# and an AI group cannot safely join on, though the article links the report. So an
# outlet's article that links a same-day research or agency report joins it on one card,
# by code from links saved with the day (the analyst's spec, 2026-11-19). A name rule
# (the report's team name or acronym plus two of its headline words) runs hidden first.

LINK_SKIP_KEVS = ('cisa_kev',)   # a KEV entry is a listing, never a report an outlet links
SANS_DATE_TAIL = re.compile(r',?\s*\((?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), [A-Z][a-z]{2} \d{1,2}(?:st|nd|rd|th)\)\s*$')
LINK_TITLE_MAX = 160


def publishers(keys):
    """The name table (keys.json 'publishers'): feed id to its team names, acronyms and
    umbrella words."""
    return {k: v for k, v in (keys.get('publishers') or {}).items() if not k.startswith('_')}


def name_hits(text, pub, umbrella=False):
    """The publisher's names found in text: a full team name in any case, an acronym only
    in capitals as a whole word, and, with umbrella, its umbrella words (which trigger a
    fetch but never a join)."""
    found = set()
    for n in pub.get('names') or []:
        if re.search(r'(?<!\w)%s(?!\w)' % re.escape(n).replace(r'\ ', r'\s+'), text or '', re.I):
            found.add(n)
    for n in pub.get('acronyms') or []:
        if re.search(r'(?<![\w-])%s(?![\w-])' % re.escape(n), text or ''):
            found.add(n)
    if umbrella:
        for n in pub.get('umbrella') or []:
            if re.search(r'(?<!\w)%s(?!\w)' % re.escape(n), text or '', re.I):
                found.add(n)
    return found


def table_names(pub):
    return set(pub.get('names') or []) | set(pub.get('acronyms') or [])


def is_original(it):
    """An item an outlet's article can link to as the report: a research or agency feed's
    own post, never a CISA KEV entry or a social post."""
    return (it.get('kind') in ('research', 'agency') and it.get('source_id') not in LINK_SKIP_KEVS
            and not it.get('kev') and not it.get('social') and bool(re.match(r'https?://', it.get('link') or '', re.I)))


def is_coverage(it):
    return it.get('kind') == 'news' and not it.get('social') and bool(re.match(r'https?://', it.get('link') or '', re.I))


def headline_pairs(a, keys, pubs):
    """Two consecutive words of a report's headline, as lowercased phrases, neither a word
    of its publisher's names nor a skipped word (keys.json 'name_match_skip_words'), and
    never across punctuation."""
    pub = pubs.get(a.get('source_id')) or {}
    skip = {w.lower() for w in keys.get('name_match_skip_words') or []}
    for n in (pub.get('names') or []) + (pub.get('acronyms') or []) + (pub.get('umbrella') or []):
        skip |= {w.lower() for w in re.findall(r'\w+', n)}
    out = []
    for seg in re.split(r'[^\w\s\'’-]+', a.get('title') or ''):
        words = re.findall(r"\w[\w'’-]*", seg)
        for x, y in zip(words, words[1:]):
            if x.lower() not in skip and y.lower() not in skip and len(x) > 1 and len(y) > 1:
                out.append('%s %s' % (x.lower(), y.lower()))
    return out


def pair_in(pairs, text):
    return any(re.search(r'(?<!\w)%s(?!\w)' % re.escape(p).replace(r'\ ', r'\s+'), text or '', re.I) for p in pairs)


def article_links(items, keys, prior, now, fetcher=None, log=print, known=None, ids=None):
    """{item link key: {'at', 'canonical', 'out', 'names', 'pairs'} or {'why': reason}}: the
    pages the link match reads, fetched here before the build like article_ids, and saved
    in the run's inputs as 'links', so a replay reads the same links and fetches nothing.

    For the items the rules leave unlinked (ids are article_ids' reading, applied first),
    on a day with a research or agency report (is_original), it reads: each report's page,
    for its address after redirects and its canonical address; each news item the run
    reads anyway (article_ids' picks, the second read's picks); and each news item whose
    headline or feed text names a same-day report's publisher, umbrella words included
    ('Google' triggers a fetch, never a join). A news page's record also keeps the team
    names in its text and the same-day reports whose headline phrase it holds, for the
    hidden name rule.

    known is the first edition's record (the afternoon update): a page in it is not
    fetched again, unless it names the publisher of a report that arrived since, whose
    phrase it has not been checked for. A failed fetch costs that page its links."""
    fetcher = fetcher or load_page
    known = dict(known or {})
    its = copy.deepcopy(items)
    for it in its:
        r = (ids or {}).get(item_link_key(it))
        if r and r.get('cve'):
            it['article_cve'] = r['cve']
    stories, unlinked = link_run(its, keys, prior, now)[:2]
    pubs = publishers(keys)
    day = lambda it: item_day(it, now)
    originals = [a for a in unlinked if is_original(a)]
    days = {day(a) for a in originals}
    news = [b for b in unlinked if is_coverage(b) and day(b) in days]
    if not news:
        return known
    anyway = {id(b) for b in news if not b.get('kev') and not cves_in(b) and lane_hits(b, keys) & ATTACK_HITS}
    anyway |= {id(b) for b in lane_check_items(stories, unlinked, keys)}
    same = lambda b: [a for a in originals if day(a) == day(b)]
    text = lambda b: '%s %s' % (b.get('title') or '', b.get('summary') or '')
    want = [b for b in news if id(b) in anyway
            or any(name_hits(text(b), pubs.get(a.get('source_id')) or {}, umbrella=True) for a in same(b))]
    if not want:
        return known
    want = [a for a in originals if day(a) in {day(b) for b in want}] + want
    fetch, seen = [], set()
    for it in want:
        k = item_link_key(it)
        if k in seen:
            continue
        seen.add(k)
        rec = known.get(k)
        if rec is None:
            fetch.append(it)
        elif is_coverage(it) and 'why' not in rec:
            arrived = {a.get('source_id') for a in same(it) if item_link_key(a) not in known}
            if any(set(rec.get('names') or []) & table_names(pubs.get(p) or {}) for p in arrived):
                fetch.append(it)
    if fetch:
        with ThreadPoolExecutor(max_workers=8) as pool:
            pages = list(pool.map(fetcher, fetch))
    else:
        pages = []
    out = dict(known)
    for it, got in zip(fetch, pages):
        k = item_link_key(it)
        was = known.get(k)
        if 'why' in got:
            # a page read again for the hidden name rule keeps the morning's record when
            # the read fails, so a live card never breaks over it (code review, 2026-11-20)
            out[k] = was if was is not None else {'why': got['why']}
            continue
        rec = {'at': no_query(got.get('at')), 'canonical': no_query(got.get('canonical')),
               'out': list(got.get('out') or [])[:LINKS_MAX], 'names': [], 'pairs': []}
        if is_coverage(it):
            body = got.get('text') or ''
            rec['names'] = sorted(set().union(*[name_hits(body, p) for p in pubs.values()]))
            rec['pairs'] = [item_link_key(a) for a in same(it) if pair_in(headline_pairs(a, keys, pubs), body)]
        if was is not None:
            # and keeps the morning's links: the read refreshes only the name rule's
            # names and phrases, so an article edited since cannot take its card apart
            rec = dict(was, names=rec['names'], pairs=rec['pairs'])
        out[k] = rec
    log('article links: %d page(s) read for the link match, %d with links%s' % (
        len(fetch), sum(1 for it in fetch if out[item_link_key(it)].get('out')),
        ', %d read earlier the same day' % (len(seen) - len(fetch)) if len(seen) > len(fetch) else ''))
    return out


# words that make a headline read as an instruction to the summary model, as in an AI
# title (summary.TITLE_BLOCK's instruction words)
LINK_TITLE_BLOCK = {'ignore', 'disregard', 'cite', 'item', 'items', 'instruction', 'instructions'}


def headline_title(a):
    """A link card's title: the report's headline as its publisher wrote it, SANS's date
    tail cut; the feed's name and 'report' when it holds a control, invisible or line
    separator character, markup or a word of LINK_TITLE_BLOCK, or runs past LINK_TITLE_MAX
    characters. The title reaches the card summary's 'Story:' line and the week brief
    outside the item fence, as an AI card's title does (security review, 2026-11-20)."""
    t = SANS_DATE_TAIL.sub('', re.sub(r'[ \t\r\n]+', ' ', a.get('title') or '').strip()).strip()
    if (not t or len(t) > LINK_TITLE_MAX or '<' in t or '>' in t
            or any(unicodedata.category(ch) in ('Cc', 'Cf', 'Zl', 'Zp') for ch in t)
            or {summary.bare(w) for w in t.split()} & LINK_TITLE_BLOCK):
        return '%s report' % a['source']
    return t


def untracked_query(url):
    """An address's query without the tracking fields normalize_url drops (utm_*, m, ref,
    source): '' when nothing else is left."""
    try:
        q = urllib.parse.urlsplit(url or '').query
    except ValueError:
        return ''
    return '&'.join(kv for kv in q.split('&') if kv and not re.match(r'(utm_[a-z]+|m|ref|source)=', kv, re.I))


def no_query(url):
    """A fetched address as the link record saves it: without its fragment and tracking
    fields, and None when a query is still left, since a page told apart by its query has
    no address form (link_form drops the query) and a redirect's query can carry
    anything (the reviews, 2026-11-20: a report that redirected to diary.html?storyid=N
    was saved as diary.html and claimed every diary)."""
    if not url or untracked_query(url):
        return None
    try:
        p = urllib.parse.urlsplit(url)
        return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path, '', ''))
    except ValueError:
        return None


def report_forms(a, rec):
    """(forms, shared): the forms (link_form) an article's link may have to point at
    report a, from its feed link, and its address after redirects and its canonical
    address from its saved record when each is on the feed link's site and ends in the
    feed link's last path word, so it names the same post, not an index, a locale page
    or a page of a list; no form without a path (the reviews, 2026-11-20: a report that
    redirected home, or named its blog index as canonical, made every article linking
    that home page a match). A feed link told apart by its query (tracking fields aside)
    gives a shared form instead: it makes its form nobody's target, its own report
    included, since link_form drops the query."""
    def parts(u):
        try:
            p = urllib.parse.urlsplit(u or '')
        except ValueError:
            return None
        return p, [x for x in (p.path or '').lower().split('/') if x]
    feed = parts(a.get('link'))
    out, shared = set(), set()
    if feed is None:
        return out, shared
    for u in [a.get('link')] + ([rec.get('at'), rec.get('canonical')] if 'why' not in rec else []):
        got = parts(u)
        if not u or got is None or not got[1] or not link_form(u):
            continue
        if u != a.get('link') and (site(u) != site(a.get('link')) or got[1][-1:] != feed[1][-1:]
                                   or untracked_query(u)):
            continue
        (shared if untracked_query(u) else out).add(link_form(u))
    return out, shared


def link_id(a):
    """A link card's id, from the report's saved item key only (never a fetched address,
    so a failed or changed fetch cannot move it): 'link-', the last words of its path,
    and six hex characters of the key's hash."""
    k = item_link_key(a)
    try:
        path = urllib.parse.urlsplit(a.get('link') or '').path
    except ValueError:
        path = ''
    tail = slug(([x for x in path.split('/') if x] or [a['source']])[-1])[:40].strip('-') or 'report'
    return 'link-%s-%s' % (tail, hashlib.sha1(k.encode('utf-8')).hexdigest()[:6])


def link_cards(unkeyed, links, keys, now, old=None, log=print):
    """(still unlinked, link cards, record or None) from the saved links (article_links).

    News item B joins report A when one of B's article links has one of A's forms
    (report_forms: its feed link, its address after redirects or its canonical address,
    each on A's site and naming a post, not an index); both are unlinked
    and from the same day; B is on another site; and A is a research or agency report
    (is_original). An article that links two reports joins neither and is recorded as
    skipped; two reports with one form are nobody's target; posts are never either side,
    and a report's links to an article count for nothing.

    The name rule runs hidden: B matches A when B's headline, feed text or article names
    A's publisher by a team name or acronym, B holds two consecutive words of A's headline
    (headline_pairs), and A is its publisher's only unlinked report that day. A match is
    saved and logged, and joins nothing.

    A card is titled by A's headline (headline_title), A first and marked as the original;
    its id comes from A's saved key (link_id), or from old's record for the same report,
    so updates and replays keep it. The record is left out when nothing fired."""
    if not links:
        return unkeyed, [], None
    pubs = publishers(keys)
    day = lambda it: item_day(it, now)
    originals = [a for a in unkeyed if is_original(a)]
    forms = {}
    for a in originals:
        mine, shared = report_forms(a, links.get(item_link_key(a)) or {})
        for f in mine:
            forms.setdefault(f, []).append(a)
        for f in shared:
            forms.setdefault(f, []).append(None)
    target = {f: v[0] for f, v in forms.items() if len(v) == 1 and v[0] is not None}
    joins, via, skipped = {}, {}, []
    for b in unkeyed:
        rec = links.get(item_link_key(b)) or {}
        if not is_coverage(b) or 'why' in rec:
            continue
        hits = {}
        for u in rec.get('out') or []:
            a = target.get(link_form(u))
            if a is not None and day(a) == day(b) and site(a['link']) != site(b['link']):
                hits.setdefault(id(a), (a, u))
        if len(hits) > 1:
            skipped.append({'item': [b['source'], b['link']], 'why': 'links %d reports' % len(hits)})
            log('  link match skipped (links %d reports): %s' % (len(hits), summary.shown(summary.item_label(b))))
            continue
        for a, u in hits.values():
            joins.setdefault(id(a), []).append(b)
            via[id(b)] = u
    taken = {id(a) for a in originals if id(a) in joins} | {id(b) for bs in joins.values() for b in bs}
    shadow = []
    per_pub = {}
    for a in originals:
        per_pub[(a.get('source_id'), day(a))] = per_pub.get((a.get('source_id'), day(a)), 0) + 1
    for b in unkeyed:
        if not is_coverage(b) or id(b) in taken:
            continue
        rec = links.get(item_link_key(b)) or {}
        feed = '%s %s' % (b.get('title') or '', b.get('summary') or '')
        for a in originals:
            pub = pubs.get(a.get('source_id'))
            if (not pub or id(a) in taken or day(a) != day(b) or per_pub[(a.get('source_id'), day(a))] != 1
                    or site(a['link']) == site(b['link'])):
                continue
            named = (set(rec.get('names') or []) | name_hits(feed, pub)) & table_names(pub)
            if named and (item_link_key(a) in (rec.get('pairs') or [])
                          or pair_in(headline_pairs(a, keys, pubs), feed)):
                shadow.append({'original': [a['source'], a['link']], 'item': [b['source'], b['link']],
                               'names': sorted(named)})
                log('  name match (hidden): %s names %s' % (summary.shown(summary.item_label(b)), summary.shown(a['source'], 80)))
    saved = {tuple(c.get('original') or ()): c.get('id') for c in ((old or {}).get('link_cards') or {}).get('cards') or []}
    cards, used = [], set()
    for a in originals:
        if id(a) not in joins:
            continue
        its = [a] + joins[id(a)]
        sid = saved.get((a['source'], a['link'])) or link_id(a)
        base, n = sid, 2
        while sid in used:
            sid, n = '%s-%d' % (base, n), n + 1
        used.add(sid)
        cards.append({
            'id': sid, 'title': headline_title(a), 'link_how': 'link', 'keys': [], 'terms': [], 'kev': [],
            'learned': [], 'learned_before': [], 'is_new': True, 'seen': {},
            'first_seen': min(item_day(i, now) for i in its), 'latest': max(i['published'] or now for i in its),
            'entries': [{'item': a, 'how': 'link', 'match': a['source'], 'where': 'link', 'alone': True,
                         'original': True}]
            + [{'item': b, 'how': 'link', 'match': a['source'], 'where': 'link', 'alone': True} for b in joins[id(a)]]})
        log('  link card: %s, %d article(s) link it' % (summary.shown(cards[-1]['title']), len(joins[id(a)])))
    if not (cards or shadow or skipped):
        return unkeyed, [], None
    record = {'cards': [{'id': c['id'], 'title': c['title'], 'how': 'link',
                         'original': [c['entries'][0]['item']['source'], c['entries'][0]['item']['link']],
                         'items': [[e['item']['source'], e['item']['link']] for e in c['entries']],
                         'via': [[e['item']['source'], e['item']['link'], via[id(e['item'])]] for e in c['entries'][1:]]}
                        for c in cards],
              'shadow': shadow, 'skipped': skipped}
    took = {id(e['item']) for c in cards for e in c['entries']}
    return [i for i in unkeyed if id(i) not in took], cards, record


def link_label(s):
    """The link card's line: which outlets' articles link the report."""
    outs = [e['item']['source'] for e in s['entries'] if not e.get('original')]
    outs = list(dict.fromkeys(outs))
    poss = [o + ("'" if o.endswith('s') else "'s") for o in outs]
    return 'Linked: %s %s to this report.' % (and_list(poss), 'article links' if len(poss) == 1 else 'articles link')


def lookup_dir():
    """The scorecard's lookup cache, beside the seen-state."""
    return os.path.join(os.path.dirname(STATE), 'lookups')


def run_inputs(items, kev_items, prior, catalog, health, errors, now, days, nfeeds, names=None):
    """Everything a run's rules read, saved in its issue as 'inputs' so a merged rule fix
    can be replayed over past issues (digest.py --replay). Saved issues used to keep only
    headlines, so after the 2026-11-01 lane fixes the Oct 30 issue could not be redone:
    The Hacker News's fake login page piece had already left the feed.

    items are the run's new items after the window and seen-state, news and posts alike,
    with their feed text; kev_items the KEV entries in the window; prior the story state
    the run started from; catalog the KEV records for every CVE those name. The run adds
    'lookups' after this (the scorecard's, when lookups are on); an issue without it is
    read as a run with lookups off, and 'article_ids' (article_ids), which an issue
    saved before 2026-11-11 lacks and is read as no ids from article text.

    names, since the names build (P3), is the register the run starts from
    (starting_register), saved as 'names' so the 5 PM update and a replay start from it
    too; an issue saved before has none and rebuilds it from 'prior'. The KEV records of
    its names' ids no item names are saved apart, as 'names_catalog' (names P4, item (5):
    in the catalog they reached the scorecard's KEV parents and, on an update whose KEV
    fetch failed, its KEV history lines), and INPUTS_VERSION stays 1, since a new version
    would make every earlier issue refuse a replay."""
    cves = input_cves(items, kev_items, prior)
    inputs = {
        'version': INPUTS_VERSION, 'now': now.isoformat(), 'days': days, 'nfeeds': nfeeds,
        'items': [item_json(i) for i in items], 'kev_items': [item_json(i) for i in kev_items],
        'prior': prior or {}, 'catalog': {c: catalog[c] for c in sorted(cves) if c in (catalog or {})},
        'health': [health_json(h) for h in health or []], 'errors': errors or {},
    }
    if names is not None:
        inputs['names'] = names
        inputs['names_catalog'] = {c: catalog[c] for c in sorted(register_ids(names) - cves) if c in (catalog or {})}
    return json.loads(json.dumps(inputs, ensure_ascii=False))


def rules_catalog(inp):
    """The KEV records the rules read from saved inputs: the catalog, less any record the
    register alone put there. Inputs saved by the names P3 code (Dec 1, 2026) mixed the
    register's records into the catalog; since P4 they sit in 'names_catalog' and the
    catalog holds only what the items, KEV entries and prior stories name."""
    cat = inp.get('catalog') or {}
    if inp.get('names') is None:
        return cat
    own = input_cves([item_back(i) for i in inp.get('items') or []], [item_back(i) for i in inp.get('kev_items') or []],
                     inp.get('prior'), inp.get('article_ids'))
    if 'names_catalog' in inp:
        # a register record an item now names (an update item, when its KEV fetch failed
        # and the morning's catalog stands) is the rules' again (code review of P4, F5)
        return dict(cat, **{c: r for c, r in (inp.get('names_catalog') or {}).items()
                            if c.upper() in own and c not in cat})
    only = register_ids(inp.get('names')) - own
    return {c: r for c, r in cat.items() if c.upper() not in only}


def drop_repeats(items):
    """Each feed's entries once: the first copy of a link a feed lists twice.

    The 2026-10-31 issue showed one Catalin Cimpanu Bluesky post twice in the Social
    posts panel. The same link from two different feeds is kept, one per source.
    """
    once, out = set(), []
    for i in items:
        k = (i['source_id'], i['key'])
        if k not in once:
            once.add(k)
            out.append(i)
    return out


def triage_ids(stories, modules=()):
    """CVE ids for cve-batch-triage: every CVE a story with new coverage holds, and every
    CVE a Metasploit Wrap Up in this run names (modules, upper case): a public module is a
    reason to triage, and the wrap-up opens no story."""
    return sorted({k.upper() for s in stories for k in s['keys'] if CVE_RE.fullmatch(k)} | set(modules))


def post_only_ids(rows, triage):
    """CVE ids, upper case and sorted, that the page's post rows (the Social posts panel
    and the cards) name and the stories do not (triage): the page lists them apart, under
    the story ids (the analyst, 2026-11-18). On Nov 18 Electrum's exploited CVE-2026-117601
    reached the issue only through a Dark Web Informer post, and the copy list left it out.
    A post still never opens a story or counts as coverage; this only puts the id where
    triage can copy it. An X post read through a Nitter instance ('mirror') is left out:
    the instance could make the words up (the security review of 2026-11-12), and a
    made-up id would reach the copy list."""
    have = set(triage)
    return sorted({m.group(0).upper() for p in rows if not p.get('mirror')
                   for m in CVE_RE.finditer(p.get('text') or '')} - have)


def watchlist(stories):
    """Stories with new coverage and no CVE yet, by title."""
    return sorted({s['title'] for s in stories if not any(CVE_RE.fullmatch(k) for k in s['keys'])})


# ---------------------------------------------------------------- building an issue

def utcnow():
    # one place for the clock, so tests can run a day that is not today
    return datetime.now(timezone.utc)


def link_run(items, keys, prior, now, register=None):
    """(stories, unlinked, left out, posts, social): the rules' reading of a run's items.
    Social posts are unverified: they sit beside stories and never open or name one, but
    their wording counts toward a story's lane (attach_posts). register is the names
    register the run starts from (names P4); the article-id and link-match passes before
    the build read without it, so at worst they fetch a page for an item it links."""
    posts = [i for i in items if i.get('social')]
    stories, ungrouped, noise = link_stories([i for i in items if not i.get('social')], keys, prior, now,
                                             register=register)
    social = link_social(posts, stories, prior, keys, now)
    attach_posts(stories, social[0])
    return stories, ungrouped, noise, posts, social


def build_issue(inputs, keys, profile, last_issue, models=True, old=None, log=print, update=None, regroup_ai=False):
    """(issue data, story state to save, the run's parts) from a run's saved inputs.

    The daily run and a replay both come through here, from the same saved inputs, so a
    replay of a day the rules have not changed gives the day's issue again. The rules
    read a copy: inputs is saved in the issue as it was given. models allows the model
    steps (AI groups, second read); old is the day's saved issue in a replay, whose AI
    groups and second-read verdicts are kept for the items they covered. The summaries
    are added after, by the caller.

    update, since 2026-11-18, is set when the day had an afternoon update: by run_update,
    which rebuilds the whole day from the morning's items plus its own, and by a replay
    of such a day. old is then the issue as last published. It holds 'at', the update's
    time (None in a replay), 'first', the first edition's, 'readings', the morning's
    stories.json (for a marker that fails at the update) and 'invest', the Investigate
    today rows last published. Every saved second-read verdict stands, and only items
    with none are read (update_read); the AI cards last published stay (extend_groups);
    a marker that fails keeps the rows last published and the morning's readings, and in
    a replay, one that failed at the update and fails again keeps that update's 'kept'
    and 'failed_at'. It gains 'grouping' ('called' or 'kept') and 'read' (the items read
    now) for the run log.

    regroup_ai, a replay's --regroup: the morning AI grouping is called again even when
    the day offers the same items (regroup's force). A day with an afternoon update keeps
    its update rule (extend_groups) and is not regrouped, with a log line. The parts gain
    'regrouped', true when a fresh grouping call's groups were used."""
    src = copy.deepcopy(inputs)
    now = datetime.fromisoformat(src['now'])
    items = [item_back(i) for i in src['items']]
    strip_trailers(items)
    kev_items = [item_back(i) for i in src['kev_items']]
    prior, catalog = src['prior'], rules_catalog(src)
    # ids read from article text (article_ids); inputs saved before they existed have none
    article = src.get('article_ids') or {}
    for it in items:
        r = article.get(item_link_key(it))
        if r and r.get('cve'):
            it['article_cve'] = r['cve']
    # the names register the day started with (an issue saved before the register
    # rebuilds it from prior): read by linking since names P4, and the start the saved
    # register is laid over (spec S3.9)
    start = starting_register(src.get('names'), prior, keys)
    stories, ungrouped, noise, posts, social = link_run(items, keys, prior, now, register=start)
    # researcher posts from earlier days that came before a story opening today; inputs
    # saved before 2026-11-12 have none
    # today's researcher posts too: a drop fetched in the same run as the first outlet
    # coverage is the commonest case, under a day ahead (2026-11-12 code review)
    first_posts(stories, [item_back(p) for p in src.get('researcher_posts') or []]
                + [p for p in posts if p.get('researcher')], keys)

    # The AI second read, before anything reads a lane: a 'no attack' verdict that passes
    # the guard moves its item out of Reported exploitation for the page, the marker and
    # the saved story state alike (the analyst, 2026-11-17). In a daily run with no key, a
    # failed call or model calls off, the word rules' lanes stand; a replay keeps the
    # day's saved verdicts, and their moves, even with model calls off. Joins made in
    # link_run (kev_story, attacked, vendor_story) read the lanes before this, so a moved
    # item may still have joined a story; the move then reaches the lanes and the marker.
    if update is not None:
        record = update_read(lane_check_items(stories, ungrouped, keys), (old or {}).get('lane_check'), models,
                             log, now.strftime('%Y-%m-%d'), update)
    else:
        record = second_read(stories, ungrouped, keys, log, old=old, models=models,
                             day=now.strftime('%Y-%m-%d')) if (models or old is not None) else None
    moved = read_moves(record, keys) if record else {}
    if moved:
        apply_read_moves(moved, stories, ungrouped)

    # The priority marker: saved, with its Investigate today rows on the daily page since
    # 2026-11-17 (version 2 stays in shadow). It reads the stories and
    # the unlinked items before any AI grouping, and a failure in it never costs the
    # day's issue: the issue records the error and the stories keep yesterday's readings.
    # It reads the lanes after the second read's moves, as the page does.
    modules = [i for i in noise if i['why'] == MODULE_ROLLUP]
    try:
        marker = mark_priority(stories, ungrouped, keys, catalog, prior, profile, last_issue, now,
                               modules=modules, looked=src.get('lookups'))
    except Exception as e:
        for s in stories:
            s.pop('priority', None)
        marker = {'shadow': True, 'shown': True, 'profile': profile['name'],
                  'error': '%s: %s' % (type(e).__name__, e)}
        if update is not None and update.get('at'):
            # an update keeps the Investigate today rows last published (D4), and each
            # story keeps the reading the morning saved: story_state would fall back to
            # prior's, which in an update is yesterday's
            marker['failed_at'] = update['at']
            marker['kept'] = json.loads(json.dumps(update.get('invest') or []))
            if update.get('kept_at'):
                marker['kept_at'] = update['kept_at']
            readings = update.get('readings') or {}
            for s in stories:
                mark = (readings.get(s['id']) or {}).get('priority')
                if mark:
                    s['priority'] = mark
        elif update is not None and ((old or {}).get('priority') or {}).get('error'):
            # a replay of an update day whose marker failed then and fails again keeps
            # the rows that update kept, and when it failed (F5)
            was = old['priority']
            for f in ('failed_at', 'kept', 'kept_at'):
                if f in was:
                    marker[f] = json.loads(json.dumps(was[f]))
    if old is not None:
        # a replay keeps the panel the day was published with: none before 2026-11-17
        # (code review, 2026-11-17: a replay from Nov 2 would add it to every page)
        marker['shown'] = bool((old.get('priority') or {}).get('shown'))

    # Link cards: an outlet's article that links a same-day research or agency report joins
    # it, by code from the saved links, before the AI grouping, which is never offered
    # those items (link_cards). An update over a first edition saved before the link match
    # builds none that day, so the morning's rows are not marked as moved (the rollout).
    linking, link_rec = [], None
    if not (update is not None and 'links' not in ((old or {}).get('inputs') or {})):
        ungrouped, linking, link_rec = link_cards(ungrouped, src.get('links'), keys, now, old=old, log=log)
    linked = {(e['item']['source'], e['item']['link']) for g in linking for e in g['entries']}

    # AI groups among the items no rule linked: shown, never saved as stories. The posts no
    # story claims are offered too (a trial since 2026-11-17), shown only (split_found)
    groups, grouping, regrouped = [], None, []
    if update is not None:
        if regroup_ai:
            log('a day with an afternoon update keeps its update grouping rule; --regroup does not apply')
        ungrouped, groups, grouping, called = extend_groups(ungrouped, now, old or {}, models, log, posts=social[1],
                                                            linked=linked)
        update['grouping'] = 'called' if called else 'kept'
    elif old is not None:
        ungrouped, groups, grouping = regroup(ungrouped, now, old, models, log, posts=social[1], linked=linked,
                                              force=regroup_ai, called=regrouped)
    elif models and can_group(ungrouped, social[1]):
        ungrouped, groups, grouping = group_unlinked(ungrouped, now, log, posts=social[1])
    if not marker.get('error'):
        lift_ai_groups(marker, linking + groups, keys)
    saved = story_state(stories, prior, now, keys, social[0], modules,
                        [i for i in noise if i['why'] == 'patch roll-up'])
    # the names register to save: the day's start with this run's stories laid over it;
    # an update and a replay start from the same saved start (spec S3.9)
    names = names_state(stories, start, now, keys)
    data = issue_data(stories + linking + groups, ungrouped, noise, kev_items, saved,
                      [health_back(h) for h in src['health']], src['errors'], now, src['days'], src['nfeeds'],
                      keys, social, catalog)
    if link_rec is not None:
        data['link_cards'] = link_rec
    if grouping is not None:
        data['ai_groups'] = grouping
    data['priority'] = marker
    data['inputs'] = inputs
    if record is not None:
        data['lane_check'] = record
        add_read_notes(data, record)
    return data, saved, {'stories': stories, 'ungrouped': ungrouped, 'noise': noise, 'posts': posts,
                         'social': social, 'marker': marker, 'regrouped': bool(regrouped), 'names': names}


# ---------------------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--all', action='store_true', help='ignore seen-state')
    ap.add_argument('--days', type=int, default=7, help='publication window in days (0 = no limit)')
    ap.add_argument('--triage-list', action='store_true', help='print CVE ids only')
    ap.add_argument('--watchlist', action='store_true', help="print stories with no CVE id")
    ap.add_argument('--no-save', action='store_true',
                    help='preview: write digests/preview.html only, save no state and no issue')
    ap.add_argument('--no-summary', action='store_true',
                    help='no model calls (no AI summary, no AI groups), even with GEMINI_API_KEY set')
    ap.add_argument('--rerender', action='store_true',
                    help='rewrite every saved issue\'s pages with the current look; fetches nothing, saves nothing')
    ap.add_argument('--refresh-pages', action='store_true',
                    help='rewrite the newest issue\'s pages and the report pages from saved data and the reports '
                         'published now; run by cve-publish-report after a push; fetches nothing')
    ap.add_argument('--profile', metavar='PATH',
                    help='team profile for the priority marker (default scripts/profile.json, an example)')
    ap.add_argument('--no-lookups', action='store_true',
                    help="skip the scorecard's CVE record and WordPress.org lookups (version 2 of the marker is then off)")
    ap.add_argument('--priority', nargs='?', const='latest', metavar='DATE',
                    help="list a saved issue's shadow priority marker (default the newest); fetches nothing")
    ap.add_argument('--replay', nargs='?', const='first', metavar='DATE',
                    help='remake the saved issues from their saved inputs with the current rules, from DATE '
                         '(default the first issue with inputs) to the newest; backs up first, fetches no feed')
    ap.add_argument('--regroup', action='store_true',
                    help='with --replay DATE: call the AI grouping again on DATE, even where it offers the '
                         'same items, for a grouping rule fix; later days keep their saved groups')
    ap.add_argument('--update-queue', action='store_true',
                    help='list the CVEs whose research is behind the coverage; reads saved state and the '
                         'DIGEST_ANALYSIS_DIR folder, fetches nothing')
    ap.add_argument('--leads', metavar='CVE',
                    help="a CVE's Bugatu items since its research was captured, split into research-team "
                         'candidates, news and agency leads, and unverified posts; fetches nothing')
    ap.add_argument('--urls', action='store_true',
                    help='with --leads: print only the research-team candidate URLs, one per line, for '
                         'update_plan.py --known')
    args = ap.parse_args()
    del RUN_USAGE[:]
    if public_env() and not args.rerender:
        # the public render only ever re-renders a copy; a run that inherited the setting
        # stops here, before the lock, a fetch or a write (code review of PR 1, finding 4),
        # and says so in the problem note, since a scheduled run prints nowhere
        msg = '%s is set: only --rerender runs with it, for the public showcase render' % PUBLIC_ENV
        print(msg, file=sys.stderr)
        report_problem(utcnow(), 'the run stopped before fetching: %s is set in its environment' % PUBLIC_ENV,
                       msg + '. Unset it where the scheduled task runs.', logged=False)
        return 2
    if args.rerender:
        return locked('rerender', lambda ctl: rerender())
    if args.refresh_pages:
        return locked('refresh-pages', lambda ctl: refresh_pages())
    if args.priority:
        return show_priority(args.priority)
    if args.urls and not args.leads:
        print('--urls goes with --leads CVE', file=sys.stderr)
        return 2
    if args.update_queue or args.leads:
        return show_queue(args.leads, args.urls)

    with io.open(os.path.join(HERE, 'feeds.json'), encoding='utf-8') as f:
        feeds_json = json.load(f)
    feeds, instances = feeds_json['feeds'], feeds_json.get('nitter_instances', [])
    with io.open(os.path.join(HERE, 'keys.json'), encoding='utf-8') as f:
        keys = json.load(f)
    problems = check_keys(keys)
    if problems:
        # before the lock and any fetch: a bad names list would key every item wrongly
        for p in problems:
            print('keys.json: %s' % p, file=sys.stderr)
        report_problem(utcnow(), 'the run stopped before fetching: keys.json has %d problem(s) in named_flaws'
                       % len(problems), '\n'.join('keys.json: %s' % p for p in problems), logged=False)
        return 2
    try:
        profile = priority.load_profile(args.profile or os.path.join(HERE, 'profile.json'))
    except ValueError as e:
        print(e, file=sys.stderr)
        return 2
    if args.regroup and not args.replay:
        print('--regroup works only with --replay', file=sys.stderr)
        return 2
    if args.replay:
        return locked('replay', lambda ctl: replay(None if args.replay == 'first' else args.replay, keys, profile,
                                                   models=not args.no_summary, regroup_ai=args.regroup))
    if args.triage_list or args.watchlist or args.no_save:
        # these print, or write the preview, and save nothing: none of the lock, the layer
        # check or the date flip applies to them
        now = utcnow()
        if args.no_save and not (args.triage_list or args.watchlist) and after_flip(now):
            # the issue is named for the UTC date, already tomorrow's (code review of PR 3, F6)
            print("after the date flip: this previews tomorrow's first edition, not an update of today's "
                  'issue; a saving run now writes nothing')
        return daily_run(args, feeds, instances, keys, profile, now)
    return locked('daily', lambda ctl: daily_run(args, feeds, instances, keys, profile, ctl['now'], ctl))


def locked(mode, body):
    """Run body(ctl) holding state/run.lock, after the checks that come before anything
    else, in this order (the afternoon update's plan, section 2; since 2026-11-18):

    1. Another run holds the lock and it is not to be taken over (take_lock): turned
       away, nothing fetched or written. A lock taken over is noted in the run's entry.
    2. A write a stopped run left half done (state/commit.journal.json) is finished
       before any state is read (recover_commit). If it cannot be, nothing is written.
    3. The private layer check (layer_guard): --replay, --rerender and --refresh-pages
       are refused, and so is a saving run on a day that already has an issue; a day's
       first run goes ahead without the layer, with the warning 'private research layer
       off'.
    4. A saving run that starts after the date flip (after_flip) writes nothing, and its
       items wait for the next morning's run. --replay, --rerender and --refresh-pages
       fetch nothing and are not held to it.

    mode is 'daily', 'replay', 'rerender' or 'refresh-pages'. A run turned away logs its entry to
    state/runs-pending.jsonl (log_pending), and so does a run that lost its lock
    (LostLock) and a saving run that fails before its write is done, once: a body that
    logged its own failure sets ctl['logged'] (run_update does), and locked() then logs
    none. ctl holds the run's time ('now') and the notes its log entry carries: a lock
    taken over, a write finished, warnings. A saving run that exits 1 or fails, or one in
    the morning hours turned away by the lock, leaves a note on the Desktop
    (report_problem)."""
    now = utcnow()
    ctl = {'now': now, 'mode': mode, 'notes': {}}
    mine, why, took = take_lock(now, mode)
    if not mine:
        turned_away(ctl, why)
        # Only while the day still has no issue: a hand run turned away because the
        # 9 AM run holds the lock is no problem once that run has saved the issue.
        if mode == 'daily' and morning_run(now) and not os.path.exists(issue_file(now.strftime('%Y-%m-%d'))):
            report_problem(now, 'the scheduled run was turned away, so it made no issue: %s' % why)
        return 0
    RUN_CTL['lock'] = mine
    if took:
        ctl['notes']['lock'] = took
        print(took)
    try:
        rc = checked_run(ctl, body)
    except LostLock as e:
        # ctl['logged']: the body logged its own failure already (run_update does)
        if not ctl.get('logged'):
            failed_run(ctl, str(e))
        rc = 1
    except Exception as e:
        if mode == 'daily':
            if not ctl.get('saved') and not ctl.get('logged'):
                if os.path.exists(journal_path()):
                    failed_run(ctl, 'the write stopped partway, %s: %s; the next run finishes it from %s'
                               % (type(e).__name__, e, journal_path()))
                else:
                    failed_run(ctl, 'failed before writing, %s: %s' % (type(e).__name__, e))
            frames = traceback.extract_tb(e.__traceback__)
            report_problem(now, 'the run failed, %s: %s' % (type(e).__name__, e),
                           'Where: %s, line %d, in %s' % (frames[-1].filename, frames[-1].lineno, frames[-1].name)
                           if frames else '')
        raise
    finally:
        RUN_CTL['lock'] = None
        release_lock(mine)
    if rc == 1 and mode == 'daily':
        report_problem(now, 'the run stopped and wrote nothing: %s' % ctl.get('why', 'exit code 1'))
    return rc


def checked_run(ctl, body):
    """locked()'s checks 2 to 4, with the lock held, then body(ctl)."""
    now, mode = ctl['now'], ctl['mode']
    done, err = recover_commit()
    if err:
        turned_away(ctl, err)
        return 1
    if done:
        ctl['notes']['recovered'] = done
        print(done)
    refuse = layer_guard(load_state())
    if refuse:
        if mode != 'daily' or os.path.exists(issue_file(now.strftime('%Y-%m-%d'))):
            turned_away(ctl, refuse)
            return 1
        warn(ctl, '%s: %s is not set, so the first run of the day renders the pages without the desk link and '
                  'the unpublished report chips' % (LAYER_WARNING, research.ENV))
    if mode == 'daily':
        try:
            flipped = after_flip(now)
        except Exception as e:  # no Eastern time: the venv lacks the tzdata package
            # fail closed: 00:00 to 05:00 UTC holds the flip in winter and in summer
            flipped = now.astimezone(timezone.utc).hour < 5
            warn(ctl, 'Eastern time unavailable (%s: %s), so the date-flip check counts 00:00 to 05:00 UTC as after '
                      'the flip; install tzdata in the venv' % (type(e).__name__, e))
        if flipped:
            turned_away(ctl, 'after the date flip', started=et_when(now), issue_date=now.strftime('%Y-%m-%d'))
            print('started %s, when the issue date is already %s; its items wait for the next morning\'s run'
                  % (et_when(now), now.strftime('%Y-%m-%d')))
            return 0
    return body(ctl)


def failed_run(ctl, why):
    """Log a run that failed or lost its lock before its write was done, in the pending
    run log, and print it."""
    entry = {'at': ctl['now'].isoformat(), 'kind': 'failed', 'reason': why}
    if ctl['mode'] != 'daily':
        entry['mode'] = '--%s' % ctl['mode']
    entry.update(ctl['notes'])
    log_pending(entry)
    ctl['why'] = why
    print(why)


def turned_away(ctl, why, **facts):
    """Log a run that writes nothing as turned away, with the reason, in the pending run
    log, and print it."""
    entry = {'at': ctl['now'].isoformat(), 'kind': 'turned away', 'reason': why}
    if ctl['mode'] != 'daily':
        entry['mode'] = '--%s' % ctl['mode']
    entry.update(facts)
    entry.update(ctl['notes'])
    log_pending(entry)
    ctl['why'] = why
    print('turned away: %s' % why)


def warn(ctl, text):
    ctl['notes'].setdefault('warnings', []).append(text)
    print(text)


def run_facts(health, x_index, release):
    """What a run that read the feeds adds to its log entry: which Nitter instance read
    each X feed (None: none answered) and the social feeds that may have dropped posts,
    for the X trial's review, and the KEV catalog's release
    time and version as downloaded (None when the KEV feed failed)."""
    out = {}
    if x_index:
        out['x_feeds'] = {h['name']: h.get('via') or None for h in health if h['id'] in x_index}
    gaps = [h['name'] for h in health if h.get('gap')]
    if gaps:
        out['gaps'] = gaps
    out['kev_release'] = dict(release) if release else None
    return out


def daily_run(args, feeds, instances, keys, profile, now, ctl=None):
    """A run that reads the feeds: a saving run, holding the lock (ctl, from locked()), or
    one that saves nothing (--triage-list, --watchlist, --no-save; ctl None)."""
    cutoff = now - timedelta(days=args.days) if args.days else None
    state = load_state()
    seen_urls = set(state.get('seen_urls', []))
    prior = load_stories()
    saved_names = load_names()  # before the fetch, so a broken names.json costs no fetch

    catalog = {}  # the whole KEV catalog by CVE, for the priority marker
    release = {}  # the KEV catalog file's release time and version, for the run log
    x_index = {f['id']: n for n, f in enumerate(f for f in feeds if f.get('platform') == 'X')}
    with ThreadPoolExecutor(max_workers=8) as pool:
        loaded = list(pool.map(lambda f: load_feed_via(f, now, catalog, instances, x_index.get(f['id'], 0), release),
                               feeds))
    items, errors, health = [], {}, []
    for f, (its, err, via) in zip(feeds, loaded):
        if err:
            errors[f['name']] = err
        health.append(note_feed(state, f, its, err, now, via))
        items.extend(its)

    # Undated items are kept: dropping them would silently lose exactly the handler
    # diaries that carry no pubDate.
    if cutoff:
        items = [i for i in items if i['published'] is None or i['published'] >= cutoff]
    for i in items:
        i['key'] = normalize_url(i['link'])
    items = drop_repeats(items)
    # the KEV panel lists the whole window, including entries an earlier run saw
    kev_items = [i for i in items if i.get('kev')]
    if not args.all:
        items = [i for i in items if i['key'] not in seen_urls]
    for h in health:
        h['new'] = sum(1 for i in items if i['source_id'] == h['id'])

    # A day that already has an issue is updated in place (the afternoon update, since
    # 2026-11-23): the 5 PM run, or any later run that
    # day, rebuilds the whole day from the morning's saved items plus its own new ones
    # (run_update). Decided from the saved issue, not from which trigger started the run.
    # --all would add the morning's items again, so a saving run with it is turned away
    # (J5); a --no-save --all preview still shows the whole fetch as a first run would.
    day = now.strftime('%Y-%m-%d')
    if not (args.triage_list or args.watchlist) and os.path.exists(issue_file(day)):
        if not args.all:
            fetched = {'items': items, 'kev_items': kev_items, 'catalog': catalog, 'health': health,
                       'errors': errors, 'nfeeds': len(feeds), 'state': state, 'release': release,
                       'x_index': x_index}
            return run_update(load_issue(day), items, fetched, args, keys, profile, now, ctl)
        if ctl is not None:
            turned_away(ctl, "--all would add the morning's items again: today's issue already exists, so this run "
                             "wrote nothing", items=len(items), errors=errors, **run_facts(health, x_index, release))
            return 0
    # taken before linking, which marks up the items; the issue is built from these. The
    # names register the run starts from goes in too (state/names.json, or rebuilt from
    # stories.json when there is none)
    inputs = run_inputs(items, kev_items, prior, catalog, health, errors, now, args.days, len(feeds),
                        names=starting_register(saved_names, prior, keys))
    # earlier days' researcher posts, for the 'First posted' line on stories opening today;
    # saved in the inputs so a replay reads the same ones. A failure costs only that line.
    try:
        inputs['researcher_posts'] = researcher_history(now)
    except Exception as e:
        print('researcher posts failed: %s: %s' % (type(e).__name__, e))

    if args.triage_list or args.watchlist:
        # read as build_issue reads it, checked and refreshed (P4 security re-review, L2)
        stories, _, noise = link_run(items, keys, prior, now,
                                     register=starting_register(inputs.get('names'), prior, keys))[:3]
        if args.triage_list:
            print(' '.join(triage_ids(stories, module_cves(noise))))
        else:
            for t in watchlist(stories):
                print(t)
        return 0

    os.makedirs(OUTDIR, exist_ok=True)
    path = os.path.join(OUTDIR, '%s.html' % now.strftime('%Y-%m-%d'))

    # One download per page across the article ids, the link match and the second read.
    with page_cache():
        # CVE ids from the article text of stories grouped by vendor alone, fetched here and
        # saved in the inputs like the lookups below. A failure costs those ids, never the issue.
        try:
            add_article_ids(inputs, article_ids(items, keys, prior, now), catalog)
        except Exception as e:
            print('article ids failed: %s: %s' % (type(e).__name__, e))
        # The link match's pages, saved the same way, so a replay joins the same articles
        # to the same reports and fetches nothing. An empty record still marks the day as
        # run with the link match (the afternoon update reads that). A failure costs the
        # link cards, never the issue.
        try:
            inputs['links'] = article_links(items, keys, prior, now, ids=inputs.get('article_ids'))
        except Exception as e:
            print('article links failed: %s: %s' % (type(e).__name__, e))

        # The scorecard's lookups, in shadow mode: fetched here, before the build, and saved
        # in the inputs, so the issue and any replay of it read the same facts. A failure
        # costs the scorecard, never the issue. A preview skips them, since they write the
        # lookup cache and a preview saves nothing (security review of PR 3, I1)
        if not args.no_lookups and not args.no_save:
            try:
                inputs['lookups'] = lookups.lookups(input_cves(items, kev_items, prior, inputs.get('article_ids')),
                                                    lookup_dir(), now, catalog)
            except Exception as e:
                print('scorecard lookups failed: %s: %s' % (type(e).__name__, e))
        data, saved, run = build_issue(inputs, keys, profile, last_issue_before(now.strftime('%Y-%m-%d')),
                                       models=not args.no_summary)
    stories, ungrouped, noise, posts, social, marker = (
        run['stories'], run['ungrouped'], run['noise'], run['posts'], run['social'], run['marker'])

    if args.no_save:
        # a look without consuming anything: no state, no saved issue, one preview page
        if not args.no_summary:
            add_summaries(data)
        print(priority_line(marker))
        print('preview, nothing saved: %s' % write_preview(data))
        return 0

    if not args.no_summary:
        add_summaries(data, week=True)
    entry = {'at': now.isoformat(), 'kind': 'first', 'items': len(items), 'stories': len(stories),
             'new': [s['title'] for s in stories if s['is_new']], 'errors': errors}
    entry.update(run_facts(health, x_index, release))
    if marker.get('error'):
        entry['priority_error'] = marker['error']
    entry.update(ctl['notes'])
    # before the write, so calls already billed are on record even if the write fails
    err = save_usage('daily', now, edition='first')
    if err:
        # the scheduled run has no console, so the failure goes in the run log
        entry['usage_error'] = err
    # every page is rendered before the first file is replaced
    pages, removals, layer = render_pages(data, saved, notes=entry)
    moved = read_pending()
    state['seen_urls'] = sorted(seen_urls | {i['key'] for i in items})
    state.pop('seen_topics', None)
    state['runs'] = merge_runs(state.get('runs', []) + [entry], moved)[-RUNS_KEPT:]
    if layer:
        # what the layer check reads: the pages now carry the private layer
        state['layer'] = {'on': True, 'at': now.isoformat()}
    # still this run's lock? A run that lost it to a takeover writes nothing (LostLock)
    hold_lock()
    # the issue, its pages, stories.json, names.json, and seen.json last: one commit
    commit(issue_files(data, pages) + [(stories_path(), stories_text(saved)), (names_path(), names_text(run['names'])),
                                       (STATE, state_text(state))],
           removals, at=now)
    ctl['saved'] = True
    clear_pending(moved)
    clear_problem()
    write_desk(layer, data)
    dest = os.environ.get(BACKUP_ENV)
    if dest:
        err = backup_state(dest)
        print('backup: %s' % ('failed, %s' % err if err else dest))
        if err:
            # the scheduled run has no console, so the failure goes in the run log
            entry['backup_error'] = err
            save_state(state)

    print('%d new item(s); %d stories (%d new); %d in scope with no key (keys.json gaps); %d left out; '
          '%d social post(s), %d beside a story' % (
              len(items) - len(posts), len(stories), sum(1 for s in stories if s['is_new']), len(ungrouped),
              len(noise), len(posts), len(social[0])))
    if errors:
        print('feeds failed: %s' % ', '.join(errors))
    print(priority_line(marker))
    print('issue: %s' % path)
    return 0


# ------------------------------------------------------------------ the afternoon update
#
# Since 2026-11-18 (the afternoon update, built as data first): a run on a day that already has an issue rebuilds the whole day, from the
# morning's saved items plus its own new ones and from the story state the day began
# with, and updates that day's issue in place. The day keeps one issue file; its first
# edition is backed up first. Since PR 3 (2026-11-23) daily_run sends every run on a day
# that already has an issue here, and the pages draw the marks it sets (issue.py).

def write_preview(data):
    """Write digests/preview.html for a --no-save run, the daily page of data, and return
    its path: the one file a preview writes."""
    os.makedirs(OUTDIR, exist_ok=True)
    path = os.path.join(OUTDIR, 'preview.html')
    with io.open(path, 'w', encoding='utf-8', newline='') as f:
        f.write(issue.render_daily(data))
    return path


SUMMARY_COUNTS = ('new_cards', 'changed_cards', 'retried', 'drafted', 'kept', 'fallback')
LEFT_OUT = 'Left out'
KEV_PLACE = 'Added to CISA KEV'  # the KEV panel's heading on the daily page


def update_inputs(was, fresh, fetched, now):
    """The day's inputs after an update (plan section 1.3): the saved inputs (was) with
    the update's new items added, each stamped 'added_at' with the update's time, the
    update's KEV list (entries new since the last edition stamped, the earlier stamps
    kept) and KEV records laid over the saved ones, and its feed health, errors and feed
    count, each feed's 'new' counting the whole day's items. The morning's health is kept
    as 'health_first' and each run is listed in 'runs'. 'now', 'prior', 'names' (the
    register the day started with), 'days', 'version' and the earlier days' researcher
    posts stay as saved.

    When the KEV feed failed (no catalog came back), the saved KEV list and records stay,
    so the panel and the marker's KEV readings do not come out empty (I5)."""
    inp = json.loads(json.dumps(was, ensure_ascii=False))
    at = now.isoformat()
    have = {(i['source_id'], item_link_key(i)) for i in inp['items']}
    for i in fresh:
        if (i['source_id'], i['key']) not in have:
            have.add((i['source_id'], i['key']))
            inp['items'].append(item_json(dict(i, added_at=at)))
    catalog = fetched.get('catalog') or {}
    if catalog:
        stamps = {(i['source_id'], item_link_key(i)): i.get('added_at') for i in was.get('kev_items', [])}
        kevs = []
        for i in fetched.get('kev_items') or []:
            j = item_json(i)
            k = (i['source_id'], i['key'])
            if k not in stamps:
                j['added_at'] = at
            elif stamps[k]:
                j['added_at'] = stamps[k]
            kevs.append(j)
        inp['kev_items'] = kevs
        cves = input_cves([item_back(i) for i in inp['items']], [item_back(i) for i in inp['kev_items']],
                          inp['prior'], inp.get('article_ids'))
        inp['catalog'] = rules_catalog(inp)
        inp['catalog'].update({c: catalog[c] for c in cves if c in catalog})
        inp['catalog'] = dict(sorted(inp['catalog'].items()))
        if inp.get('names') is not None:
            extra = register_ids(inp['names']) - cves
            have = {c: r for c, r in (inp.get('names_catalog') or {}).items() if c in extra}
            have.update({c: catalog[c] for c in extra if c in catalog})
            inp['names_catalog'] = dict(sorted(have.items()))
    per_feed = {}
    for i in inp['items']:
        per_feed[i['source_id']] = per_feed.get(i['source_id'], 0) + 1
    inp['health'] = [health_json(dict(h, new=per_feed.get(h['id'], 0))) for h in fetched['health']]
    inp['health_first'] = was.get('health_first') or was.get('health') or []
    inp['errors'] = dict(fetched.get('errors') or {})
    inp['nfeeds'] = fetched.get('nfeeds', inp.get('nfeeds'))
    release = fetched.get('release')
    inp['runs'] = list(was.get('runs') or [{'at': was['now'], 'kind': 'first'}]) + [
        {'at': at, 'kind': 'update', 'items': len(inp['items']) - len(was['items']),
         'kev_release': dict(release) if release else None}]
    return json.loads(json.dumps(inp, ensure_ascii=False))


def backup_first_edition(day, now):
    """Copy what an update may replace into state/backups/update-<time>/ (plan 5.1),
    before any model call or page fetch: the day's issue file, every page under digests/
    the write may rewrite (the pages render_pages renders: the day's Left out page, this
    week's and last week's daily pages and week pages, weekly.html, index.html
    and the report pages), stories.json, names.json, seen.json and usage.jsonl. Each copy
    is checked by size. Returns (folder, its name for the records, the error of the copy into
    DIGEST_BACKUP_DIR/backups/ or None).

    Raises OSError when the backup cannot be made, after removing what it copied: the
    update then writes nothing (H2). Only the outside copy may fail and the update go on
    (H3). Nothing deletes a backup (H6), and none lives under digests/ (H5)."""
    folder = os.path.join(os.path.dirname(STATE), 'backups', 'update-%s' % now.strftime('%Y-%m-%d-%H%M%S'))
    if os.path.exists(folder):
        raise OSError('the backup folder %s already exists' % folder)
    wanted = [(issue_file(day), os.path.join('issues', '%s.json' % day))]
    wanted += [(p, os.path.basename(p)) for p in (stories_path(), names_path(), STATE, usage_path())]
    last_week = (datetime.strptime(issue.week_start(day), '%Y-%m-%d') - timedelta(days=7)).strftime('%Y-%m-%d')
    pages = {'weekly.html', 'index.html', issue.left_out_name(day), issue.week_page(last_week), issue.week_page(day)}
    pages |= {'%s.html' % dd for dd in issue.week_dates(last_week) + issue.week_dates(day)}
    wanted += [(os.path.join(OUTDIR, n), os.path.join('digests', n)) for n in sorted(pages)]
    reports = os.path.join(OUTDIR, reportpages.DIR)
    if os.path.isdir(reports):
        wanted += [(os.path.join(reports, n), os.path.join('digests', reportpages.DIR, n))
                   for n in sorted(os.listdir(reports)) if n.endswith('.html')]
    try:
        os.makedirs(folder)
        for src, rel in wanted:
            if not os.path.isfile(src):
                continue
            dst = os.path.join(folder, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(src, dst)
            if os.path.getsize(dst) != os.path.getsize(src):
                raise OSError('the backup copy of %s is %d bytes, not %d' % (src, os.path.getsize(dst),
                                                                             os.path.getsize(src)))
    except BaseException:
        shutil.rmtree(folder, ignore_errors=True)
        raise
    try:
        name = os.path.relpath(folder, os.path.dirname(os.path.dirname(STATE))).replace(os.sep, '/')
    except ValueError:  # another drive
        name = folder
    ext, copy_err = os.environ.get(BACKUP_ENV), None
    if ext:
        try:
            shutil.copytree(folder, os.path.join(ext, 'backups', os.path.basename(folder)))
        except OSError as e:
            copy_err = ('copying the backup into %s/backups failed (%s: %s); it is still in %s'
                        % (BACKUP_ENV, type(e).__name__, e, name))
    return folder, name, copy_err


def item_places(data):
    """(place, holder, lane name, label, row, key) for every headline, row and post on an
    issue, every entry in its KEV panel and every row on its Left out page. The place is
    its words in a move's before and after ('Reported exploitation: the SonicWall SonicOS
    card'); the holder is what the item sits in: ('story', id) for a card or a story's row,
    ('row', lane key) for an unlinked row, ('rollups',), ('panel',) for the Social posts
    panel, ('kev',) for the KEV panel, or ('left out',); the label is what a Moved mark
    says it came from; key is the item's (source, link). A KEV panel row names its entry
    by CVE, so it takes the key of that entry's KEV item in the issue's inputs: a KEV
    item a card no longer shows is still on the page there (F1, the 2026-11-18 review)."""
    for ln in data['lanes']:
        for c in ln['cards']:
            label = 'the %s card' % c['title']
            for r in c['items'] + list(c.get('social') or []):
                yield '%s: %s' % (ln['name'], label), ('story', c['id']), ln['name'], label, r, (r['source'], r['link'])
        for r in ln['compact']:
            if r.get('story'):
                yield ('%s: %s, %s' % (ln['name'], issue.SINGLES, r.get('name') or r['title']), ('story', r['story']),
                       ln['name'], issue.SINGLES, r, (r['source'], r['link']))
            else:
                yield ('%s: %s' % (ln['name'], issue.SINGLES), ('row', ln['key']), ln['name'], issue.SINGLES, r,
                       (r['source'], r['link']))
        for r in ln.get('rollups', []):
            yield 'Patch roll-ups', ('rollups',), ln['name'], 'Patch roll-ups', r, (r['source'], r['link'])
    for p in data.get('social', []):
        yield 'Social posts', ('panel',), None, 'Social posts', p, (p['source'], p['link'])
    kev = {}
    for i in (data.get('inputs') or {}).get('kev_items', []):
        if i.get('kev'):
            kev.setdefault(i['kev']['cve'], []).append((i['source'], i['link']))
    for r in data.get('kev', []):
        for k in kev.get(r['cve'], []):
            yield KEV_PLACE, ('kev',), None, KEV_PLACE, r, k
    for p in data.get('social_left_out', []):
        yield LEFT_OUT, ('left out',), None, LEFT_OUT, p, (p['source'], p['link'])
    for g in data.get('left_out', []):
        for r in g['items']:
            yield LEFT_OUT, ('left out',), None, LEFT_OUT, r, (r['source'], r['link'])


def place(data):
    """{(source, link): {place: (holder, lane name, label, row)}}: item_places by item."""
    out = {}
    for where, holder, lane, label, r, k in item_places(data):
        out.setdefault(k, {})[where] = (holder, lane, label, r)
    return out


def shown_before(data):
    """place(data) for the issue as last published, less the KEV entries it showed only in
    the KEV panel: the panel counts as a place an item can move to, never as one it can
    be lost from or move off. So a panel-only entry missing from a later KEV list (CISA
    withdrew it) costs no update, and one an outlet covers later is new to its card, not
    a move, as before the panel counted."""
    return {k: v for k, v in place(data).items() if any(h[0] != ('kev',) for h in v.values())}


def story_holders(data):
    """{story id: (lane name, card or row)} for every card and story row on an issue."""
    out = {}
    for ln in data['lanes']:
        for c in ln['cards']:
            out.setdefault(c['id'], (ln['name'], c))
        for r in ln['compact']:
            if r.get('story'):
                out.setdefault(r['story'], (ln['name'], r))
    return out


def update_moves(old, new, at):
    """The placements an update changed, old being the issue as last published and new
    the rebuild (plan 3.3), as the issue's 'moves' entries, each with the Moved mark it
    sets ('mark') and, for an item, the places the mark goes ('to'):

    - a story whose card or row changed lane: {'kind': 'story', 'story', 'before' and
      'after' lane names}, marked on its card or row 'from' the old lane. Its headlines,
      which only moved with it, get no mark of their own;
    - an item or post now held by something else: {'kind': 'item' or 'post', 'source',
      'link', 'before', 'after'}, marked in each new place 'from' what it left: 'the X
      card', 'Single items' (a row, in the same lane; else the old lane's name),
      'Social posts', 'Patch roll-ups', 'Left out' or the KEV panel; an item that only
      gained a place is marked 'also' there, and one that only left a place is marked
      'from' it where it still is (a KEV entry whose card no longer shows it, in the KEV
      panel), so every move is marked. No mark goes on the Left out page.

    An item the last edition did not show (a post only counted there), or showed only in
    the KEV panel (shown_before), is not a move."""
    out = []
    a_st = story_holders(old)
    for sid, (lane, h) in story_holders(new).items():
        if sid in a_st and a_st[sid][0] != lane:
            out.append({'at': at, 'kind': 'story', 'title': h.get('title') if 'items' in h else h.get('name') or
                        h.get('title'), 'story': sid, 'before': a_st[sid][0], 'after': lane,
                        'mark': {'from': a_st[sid][0], 'at': at}})
    a, b = shown_before(old), place(new)
    for k in sorted(set(a) & set(b)):
        ha = {v[0] for v in a[k].values()}
        hb = {v[0] for v in b[k].values()}
        if ha == hb:
            continue
        # a headline or post names the move; a KEV panel row has neither, so one from the
        # last edition stands in when the item is now only in the panel
        rows = [v[3] for v in list(b[k].values()) + list(a[k].values())]
        row = next((r for r in rows if r.get('title') or r.get('text')), rows[0])
        entry = {'at': at, 'kind': 'post' if 'text' in row and 'title' not in row else 'item',
                 'title': row.get('title') or (row.get('text') or '')[:100], 'source': k[0], 'link': k[1],
                 'before': ' and '.join(sorted(a[k])), 'after': ' and '.join(sorted(b[k]))}
        left = [v for w, v in sorted(a[k].items()) if v[0] not in hb]
        to = sorted(w for w, v in b[k].items() if v[0] not in ha and w != LEFT_OUT)
        if not to and left:
            to = sorted(w for w in b[k] if w != LEFT_OUT)
        if to:
            if left:
                _, lane, label, _ = left[0]
                if label == issue.SINGLES and lane != b[k][to[0]][1]:
                    label = lane
                entry['mark'] = {'from': label, 'at': at}
            else:
                entry['mark'] = {'also': True, 'at': at}
            entry['to'] = to
        out.append(entry)
    return out


def apply_marks(data, moves):
    """Set each move's Moved mark where it still applies, in the moves' order: a story's
    on its card or row while it sits in the move's 'after' lane, an item's on its rows
    in the places the mark went ('to'). So a later update, and a replay, set the marks
    of the moves before them again (plan 1.6, step 7)."""
    holders = story_holders(data)
    rows = {}
    for where, _, _, _, r, k in item_places(data):
        rows.setdefault(k, []).append((where, r))
    for mv in moves:
        if not mv.get('mark'):
            continue
        if mv.get('kind') == 'story':
            h = holders.get(mv.get('story'))
            if h and h[0] == mv.get('after'):
                h[1]['moved'] = dict(mv['mark'])
        else:
            for where, r in rows.get((mv.get('source'), mv.get('link')), []):
                if where in (mv.get('to') or []):
                    r['moved'] = dict(mv['mark'])


def marks_at(data, at):
    """How many Moved marks on the issue page carry the time at: on cards, headlines,
    rows, posts and KEV panel rows (the Left out page has none)."""
    n = sum(1 for ln in data['lanes'] for c in ln['cards'] if (c.get('moved') or {}).get('at') == at)
    return n + sum(1 for where, _, _, _, r, _ in item_places(data)
                   if where != LEFT_OUT and (r.get('moved') or {}).get('at') == at)


def inv_key(r):
    return ('story', r['id']) if r.get('id') else ('item', r.get('source'), r.get('link'))


def invest_rows(p):
    """The Investigate today rows an issue's marker shows: when it failed, the rows it
    kept from the edition before (D4)."""
    p = p or {}
    if p.get('error'):
        return list(p.get('kept') or [])
    return [r for r in p.get('stories', []) + p.get('items', []) if r.get('outcome') == priority.INVESTIGATE]


def invest_rows_time(old, first):
    """When the rows invest_rows gives were read: for a marker that failed, the time its
    kept rows date from ('kept_at', or for one saved before 2026-11-23 the last edition
    before it failed), else the last edition's time. Saved with a failed update's kept
    rows, so a second failed update the same day still says the rows are the morning's
    (code review of PR 3, F3)."""
    p = old.get('priority') or {}
    eds = [x['at'] for x in old.get('editions') or [] if isinstance(x.get('at'), str)]
    if p.get('error'):
        if p.get('kept_at'):
            return p['kept_at']
        failed = p.get('failed_at')
        eds = [t for t in eds if isinstance(failed, str) and t < failed]
    return eds[-1] if eds else first


def stamp_priority(p, was, at):
    """The marker's update stamps (D2, Q9): a row that reads Investigate today now and did
    not in the edition before (was) gets 'added_at'; a row stamped by an earlier update
    keeps its stamp. A row shown at Investigate before that no longer reads it goes in
    'kept' with its current reading and the time it left ('at'), or marked 'gone' when
    its story or item is not read at all; rows kept by an earlier update stay kept until
    they read Investigate again. In a replay (at None) both are carried from was, but
    not the rows a marker that failed kept (F5): a replay whose marker reads again has
    its own rows. A marker that failed has its kept rows already (build_issue)."""
    if not p or p.get('error'):
        return
    was = was or {}
    inv = lambda r: (r or {}).get('outcome') == priority.INVESTIGATE
    rows = {inv_key(r): r for r in p.get('stories', []) + p.get('items', [])}
    if at is None:
        before = {inv_key(r): r for r in was.get('stories', []) + was.get('items', [])}
        for k, r in rows.items():
            if inv(r) and inv(before.get(k)) and before[k].get('added_at'):
                r['added_at'] = before[k]['added_at']
        kept = [] if was.get('error') else [r for r in was.get('kept') or [] if not inv(rows.get(inv_key(r)))]
    else:
        last = {inv_key(r): r for r in invest_rows(was)}
        for k, r in rows.items():
            if inv(r):
                if k not in last:
                    r['added_at'] = at
                elif last[k].get('added_at'):
                    r['added_at'] = last[k]['added_at']
        earlier = [] if was.get('error') else [r for r in was.get('kept') or [] if inv_key(r) not in last]
        kept = []
        for r, when in [(r, at) for r in last.values()] + [(r, r.get('at')) for r in earlier]:
            cur = rows.get(inv_key(r))
            if inv(cur):
                continue
            if cur is not None:
                kept.append(dict(cur, at=when))
            else:
                kept.append(dict({k: v for k, v in r.items() if k != 'added_at'}, outcome=None, reasons=[],
                                 gone=True, at=when))
    if kept:
        p['kept'] = kept


def stamp_marks(data, old, at=None):
    """The update's marks on a rebuilt day (plan 3.3, 1.6 step 7), old being the issue as
    last published: 'added_at' on every headline, row, post, Left out row and KEV row an
    update fetched, from the stamps in the inputs; 'added_at' on a card, and 'new_story'
    on a story's row, when the story first appeared in an update; the saved moves'
    Moved marks set again, then this update's moves (update_moves) added and marked; the
    marker's stamps and kept rows (stamp_priority). at is the update's time; None in a
    replay, which carries the moves, the edition list, the first edition's backup and the
    marker's stamps over from old. Returns {'moved': the marks this update set,
    'new_stories': the stories it opened}."""
    inp = data.get('inputs') or {}
    stamps = {(i['source'], i['link']): i['added_at'] for i in inp.get('items', []) if i.get('added_at')}
    for _, holder, _, _, r, k in item_places(data):
        if holder != ('kev',) and k in stamps:  # the KEV rows' stamps come from the KEV list, below
            r['added_at'] = stamps[k]
    # the Left out page's in-scope list holds copies of rows the lanes show (code review
    # of PR 3, F4): they carry the same mark
    for r in data.get('queue') or []:
        if (r.get('source'), r.get('link')) in stamps:
            r['added_at'] = stamps[(r['source'], r['link'])]
    kev = {i['kev']['cve']: i['added_at'] for i in inp.get('kev_items', []) if i.get('added_at') and i.get('kev')}
    for r in data.get('kev', []):
        if r['cve'] in kev:
            r['added_at'] = kev[r['cve']]
    prior, opened = inp.get('prior') or {}, 0
    for ln in data['lanes']:
        for c in ln['cards']:
            ts = [r.get('added_at') for r in c['items']]
            if c.get('status') == 'new' and ts and all(ts):
                c['added_at'] = min(ts)
                opened += c['added_at'] == at and not c['id'].startswith(('ai-', 'link-'))
        for r in ln['compact']:
            if r.get('story') and r.get('added_at') and r['story'] not in prior:
                r['new_story'] = True
                opened += r['added_at'] == at
    data['moves'] = list(old.get('moves') or []) + (update_moves(old, data, at) if at else [])
    apply_marks(data, data['moves'])
    stamp_priority(data.get('priority'), old.get('priority'), at)
    if at is None:
        for f in ('editions', 'first_edition_backup'):
            if f in old:
                data[f] = old[f]
    return {'moved': marks_at(data, at) if at else 0, 'new_stories': opened}


def summary_fallback(was, card, at, first):
    """A card's morning summary kept after its redraft failed or was not made (Q7, the
    analyst's answer of 2026-11-18): only the sentences whose cited item is still on the
    card, with 'before' saying when it was drafted ('drafted'), how many headlines and
    posts the card gained since ('added') and at which update ('at'). None when the card
    had no summary or none of its sentences is left."""
    sm = (was or {}).get('summary')
    if not sm or not sm.get('sentences'):
        return None
    links = {r['link'] for r in card['items'] + list(card.get('social') or [])}
    keep = [s for s in sm['sentences'] if s.get('link') in links]
    if not keep:
        return None
    before = sm.get('before') or {}
    had = {r['link'] for r in was['items'] + list(was.get('social') or [])}
    out = {k: v for k, v in sm.items() if k not in ('at', 'before')}
    out['sentences'] = keep
    out['before'] = {'drafted': before.get('drafted') or sm.get('at') or first,
                     'added': before.get('added', 0) + len(links - had), 'at': at}
    return out


def update_summaries(data, old, models, at, first, log=print):
    """The rebuilt day's card summaries (plan 3.4, Q6): a card offered the same items
    (summary.offer_key) as one last published keeps that card's summary word for word;
    the rest are drafted, each stamped 'at'. Counted as new cards (an id not on the page
    before), changed cards (the same id, a different offer) and retries (the same
    offer, but its summary failed, kept none of its sentences, or was never made, or it
    is a morning summary kept after a failed redraft: failed cards are retried, the
    analyst's answer). With a model and no stop, their sum is the calls made. A draft
    that keeps no sentence counts as failed, like one that did not come back, and a card
    left with neither takes its morning summary's sentences still on it
    (summary_fallback), so a good summary is never replaced by an empty one. Returns
    (counts, the reason drafting stopped or '')."""
    was = {c['id']: c for ln in old['lanes'] for c in ln['cards']}
    by_offer = {}
    for c in was.values():
        if 'summary' in c:
            by_offer.setdefault(summary.offer_key(c), c['summary'])
    good = lambda sm: bool(sm and sm.get('sentences'))
    counts = dict.fromkeys(SUMMARY_COUNTS, 0)
    todo = []
    for ln in data['lanes']:
        for c in ln['cards']:
            k = summary.offer_key(c)
            if good(by_offer.get(k)) and not by_offer[k].get('before'):
                c['summary'] = by_offer[k]
                counts['kept'] += 1
                continue
            if k in by_offer or (c['id'] in was and summary.offer_key(was[c['id']]) == k):
                counts['retried'] += 1
            elif c['id'] in was:
                counts['changed_cards'] += 1
            else:
                counts['new_cards'] += 1
            todo.append(c)
    draft, stopped = None, ''
    if todo and models:
        draft, why = summary.make_drafter()
        if not draft:
            log('no AI summary for the %d new or changed card(s): %s' % (len(todo), why))
    if draft:
        with metered('summary', data['date'], draft):
            stopped = summary.add_to_issue(data, draft, log, todo=todo)[3]
        for c in todo:
            if c.get('summary'):
                c['summary']['at'] = at
                counts['drafted'] += good(c['summary'])
    for c in todo:
        if not good(c.get('summary')):
            fb = summary_fallback(was.get(c['id']), c, at, first)
            if fb:
                c['summary'] = fb
                counts['fallback'] += 1
    return counts, stopped


def update_brief(data, old, models, at, first, added, stopped, log=print):
    """The rebuilt day's week in brief (plan 3.7, C9): kept when it covers the same
    stories and items (summary.brief_basis), drafted again when not, stamped 'at'. When
    that draft fails, model calls are off or the card summaries stopped, the brief last
    published is kept with 'before' ({'drafted', 'added', 'at'}). Returns 'kept',
    'drafted', 'fallback' or 'none'."""
    week = issue.build_weekly(load_issues(data)[1], data['date'])
    basis = summary.brief_basis(week)
    ob = old.get('week_brief')
    if ob and ob.get('basis') == basis:
        data['week_brief'] = ob
        return 'kept'
    draft = summary.make_drafter()[0] if models and not stopped else None
    if draft:
        with metered('week_brief', data['date'], draft):
            fresh = summary.week_brief(week, draft, log)
        if fresh:
            fresh['at'] = at
            data['week_brief'] = fresh
            return 'drafted'
    if ob and ob.get('sentences'):
        before = ob.get('before') or {}
        data['week_brief'] = dict({k: v for k, v in ob.items() if k not in ('at', 'before')}, before={
            'drafted': before.get('drafted') or ob.get('at') or first, 'added': before.get('added', 0) + added,
            'at': at})
        return 'fallback'
    return 'none'


def check_first_edition(old, data):
    """The (source, link) of every headline, row, post and KEV entry the issue as last
    published shows that the rebuild places nowhere: an update that would lose one
    writes nothing (plan section 3, step 7). The KEV panel counts as a place an item can
    go to (item_places), so a KEV entry whose card no longer shows it is a move, not a
    loss; an entry the panel alone showed is not held to it (shown_before). Run straight
    after the build, before any summary or brief call (F1)."""
    return sorted(set(shown_before(old)) - set(place(data)))


def run_update(old, new_items, fetched, args, keys, profile, now, ctl=None):
    """The afternoon update (plan section 3): rebuild the day of old, its saved issue, from
    the morning's saved items plus the new ones, and write it over that issue.

    new_items are the fetch's items no run has seen; fetched is what main()'s fetch
    gathered: 'items', 'kev_items', 'catalog', 'health', 'errors', 'nfeeds', 'state' (the
    loaded seen.json, its feed notes updated), 'release' (the KEV file's release time)
    and 'x_index' (the X feeds' places). args are main()'s; ctl is locked()'s, or None.
    Returns 0, or 1 when it stopped and wrote nothing. In order:

    1. Nothing new (no item outside seen.json and the day's saved inputs): logged as
       'nothing new' in runs-pending.jsonl, with no call and no write. When fetched items
       seen.json does not list are all in the day's issue already, seen.json was restored
       or a write journal deleted, and the next morning would show them again: the entry
       counts them ('in_issue_not_seen') and a note goes on the Desktop. They are not
       marked seen here, since that would be a write.
    2. The backup (backup_first_edition). If it fails, the update stops, logged.
    3. The inputs (update_inputs), the article ids (the morning's pages not read again)
       and the lookups (the morning's kept if they fail).
    4. One build of the whole day (build_issue with update), at the first edition's
       clock (inputs.now) from the day-start story state (inputs.prior).
    5. The check that no item last shown is lost (check_first_edition): one would be,
       and the update writes nothing, before any summary or brief call.
    6. The summaries (update_summaries), the week in brief (update_brief) and the marks
       (stamp_marks).
    7. The usage line, then every page rendered and one commit, as daily_run does.
    8. The desk, the copy into DIGEST_BACKUP_DIR and the run log entry ('update').

    A failure before the write is logged as 'failed' in runs-pending.jsonl and raised,
    with ctl['logged'] set, so locked() does not log it twice; the files the write
    would replace stay byte for byte (plan 5.4). A lost lock (LostLock) is not logged
    here: it goes up to locked(), which logs it as 'lost the lock'.

    With args.no_save (J6, since PR 3) it is a preview: the same rebuild, summaries and
    marks, written to digests/preview.html only, with no backup, no lookup refresh (the
    morning's lookups stand), no usage line, no run log entry and nothing marked seen.
    With nothing new, the preview is the day's issue as last published."""
    preview = bool(getattr(args, 'no_save', False))
    ctl = ctl if ctl is not None else {'now': now, 'mode': 'daily', 'notes': {}}
    was = old.get('inputs') or {}
    health, errors = fetched['health'], fetched.get('errors') or {}
    facts = run_facts(health, fetched.get('x_index') or {}, fetched.get('release'))
    if was.get('version') != INPUTS_VERSION:
        why = ("the day's issue was saved without inputs, so it cannot be rebuilt; its new items wait for "
               "tomorrow's issue")
        if preview:
            print('preview, nothing saved: %s' % why)
            return 1
        turned_away(ctl, why, items=len(new_items), **facts)
        return 1
    have = {(i['source_id'], item_link_key(i)) for i in was['items']}
    fresh = [i for i in new_items if (i['source_id'], i['key']) not in have]
    if preview:
        if not fresh:
            print('nothing new since the last edition: the preview shows the issue as last published')
            print('preview, nothing saved: %s' % write_preview(old))
            return 0
        return update_day(old, new_items, fresh, fetched, args, keys, profile, now, ctl, None, facts)
    if not fresh:
        entry = {'at': now.isoformat(), 'kind': 'nothing new', 'items': len(new_items), 'errors': errors}
        if new_items:
            entry['in_issue_not_seen'] = len(new_items)
        entry.update(facts)
        entry.update(ctl['notes'])
        log_pending(entry)
        print('nothing new since the last edition: no model call, nothing written')
        if new_items:
            what = ("%d item(s) are in the day's issue but not in seen.json, so the next morning's issue would show "
                    "them again: seen.json was restored from a backup, or a write journal was deleted"
                    % len(new_items))
            print(what)
            report_problem(now, what, 'The update wrote nothing and did not mark them seen.')
        return 0
    try:
        folder, name, copy_err = backup_first_edition(old['date'], now)
    except OSError as e:
        failed_run(ctl, 'the backup of the first edition failed (%s: %s), so the update stopped before any model '
                        'call or write; its %d new item(s) stay unseen' % (type(e).__name__, e, len(fresh)))
        ctl['logged'] = True
        return 1
    print('first edition backed up to %s' % name)
    if copy_err:
        print(copy_err)
    try:
        return update_day(old, new_items, fresh, fetched, args, keys, profile, now, ctl, (folder, name, copy_err),
                          facts)
    except LostLock:
        # locked() logs it, as 'lost the lock'; the usage line is already written
        # (hold_lock comes after it)
        raise
    except Exception as e:
        if not ctl.get('saved'):
            save_usage('daily', now, edition='update')  # calls billed before the failure still cost
            if os.path.exists(journal_path()):
                failed_run(ctl, 'the update\'s write stopped partway, %s: %s; the next run finishes it from %s'
                           % (type(e).__name__, e, journal_path()))
            else:
                failed_run(ctl, 'the update failed before writing, %s: %s' % (type(e).__name__, e))
            ctl['logged'] = True
        raise


def update_day(old, new_items, fresh, fetched, args, keys, profile, now, ctl, backup, facts):
    """run_update's steps 3 to 8, after the backup. backup is (folder, name, copy error),
    or None for a --no-save preview, which stops after the marks and writes only
    digests/preview.html."""
    preview = backup is None
    folder, name, copy_err = backup or (None, None, None)
    day, was = old['date'], old['inputs']
    models, at = not args.no_summary, now.isoformat()
    first = (old.get('editions') or [{}])[0].get('at') or was['now']
    inputs = update_inputs(was, fresh, fetched, now)
    items = [item_back(i) for i in inputs['items']]
    catalog = fetched.get('catalog') or {}
    # one download per page across the article ids, the link match and the second read
    with page_cache():
        try:
            add_article_ids(inputs, article_ids(items, keys, inputs['prior'], datetime.fromisoformat(inputs['now']),
                                                known=was.get('article_ids')), catalog)
        except Exception as e:
            print('article ids failed: %s: %s; the first edition\'s are kept' % (type(e).__name__, e))
        if 'links' in was:
            try:
                inputs['links'] = article_links(items, keys, inputs['prior'], datetime.fromisoformat(inputs['now']),
                                                known=was.get('links'), ids=inputs.get('article_ids'))
            except Exception as e:
                print('article links failed: %s: %s; the first edition\'s are kept' % (type(e).__name__, e))
        else:
            # the rollout: build_issue makes no link card on this update either
            print('article links: the first edition was saved before the link match; it starts with the next one')
        # a preview saves nothing, the lookup cache included: the morning's lookups stand
        if not args.no_lookups and not preview:
            try:
                inputs['lookups'] = lookups.lookups(
                    input_cves(items, [item_back(i) for i in inputs['kev_items']], inputs['prior'],
                               inputs.get('article_ids')), lookup_dir(), now, catalog or rules_catalog(inputs))
            except Exception as e:
                print('scorecard lookups failed: %s: %s; the first edition\'s are kept' % (type(e).__name__, e))
        ctx = {'at': at, 'first': first, 'readings': load_stories(), 'invest': invest_rows(old.get('priority')),
               'kept_at': invest_rows_time(old, first)}
        data, saved, run = build_issue(inputs, keys, profile, last_issue_before(day), models=models, old=old,
                                       update=ctx)
    # before the summaries and the brief, so a refusal costs no more calls (F1)
    lost = check_first_edition(old, data)
    if lost and preview:
        print('preview, nothing saved: the rebuild would lose %d first-edition item(s), so no update would be '
              'written' % len(lost))
        return 1
    if lost:
        save_usage('daily', now, edition='update')
        turned_away(ctl, 'the rebuild would lose %d first-edition item(s), so the update wrote nothing' % len(lost),
                    lost=[list(k) for k in lost[:20]], **facts)
        ctl['logged'] = True
        return 1
    sums, stopped = update_summaries(data, old, models, at, first)
    brief = update_brief(data, old, models, at, first, len(fresh), stopped)
    marks = stamp_marks(data, old, at)
    edition = {'at': at, 'kind': 'update', 'added': len(fresh), 'new_stories': marks['new_stories'],
               'cards_changed': sums['changed_cards'], 'moved': marks['moved'], 'backup': name}
    data['editions'] = list(old.get('editions') or [{'at': first, 'kind': 'first'}]) + [edition]
    data['first_edition_backup'] = old.get('first_edition_backup') or name
    marker = run['marker']
    if preview:
        # what the update would publish, marks included; nothing else is written
        print(priority_line(marker))
        print('preview, nothing saved: %s' % write_preview(data))
        return 0
    entry = {'at': at, 'kind': 'update', 'items': len(new_items), 'added': len(fresh),
             'stories': len(run['stories']), 'new_stories': marks['new_stories'],
             'cards_changed': sums['changed_cards'], 'moved': marks['moved'],
             'new': [c['title'] for ln in data['lanes'] for c in ln['cards'] if c.get('added_at') == at
                     and not c['id'].startswith(('ai-', 'link-'))]
             + [r.get('name') or r['title'] for ln in data['lanes'] for r in ln['compact']
                if r.get('new_story') and r.get('added_at') == at],
             'errors': fetched.get('errors') or {}, 'backup': name, 'summaries': sums,
             'grouping': ctx.get('grouping', 'kept'), 'second_read': {'read': ctx.get('read', 0)},
             'week_brief': brief}
    entry.update(facts)
    if copy_err:
        entry['backup_copy_error'] = copy_err
    if marker.get('error'):
        entry['priority_error'] = marker['error']
    entry.update(ctl['notes'])
    # before the write, so calls already billed are on record even if the write fails
    err = save_usage('daily', now, edition='update')
    if err:
        entry['usage_error'] = err
    # every page is rendered before the first file is replaced
    pages, removals, layer = render_pages(data, saved, notes=entry)
    pending = read_pending()
    state = fetched['state']
    state['seen_urls'] = sorted(set(state.get('seen_urls', [])) | {i['key'] for i in new_items})
    state.pop('seen_topics', None)
    state['runs'] = merge_runs(state.get('runs', []) + [entry], pending)[-RUNS_KEPT:]
    if layer:
        state['layer'] = {'on': True, 'at': at}
    hold_lock()
    # the issue, its pages, stories.json, names.json, and seen.json last: one commit, its
    # journal naming the backup
    commit(issue_files(data, pages) + [(stories_path(), stories_text(saved)), (names_path(), names_text(run['names'])),
                                       (STATE, state_text(state))],
           removals, at=now, backup=folder)
    ctl['saved'] = True
    clear_pending(pending)
    clear_problem()
    write_desk(layer, data)
    dest = os.environ.get(BACKUP_ENV)
    if dest:
        err = backup_state(dest)
        print('backup: %s' % ('failed, %s' % err if err else dest))
        if err:
            entry['backup_error'] = err
            save_state(state)
    print('update: %d new item(s), %d new stor%s, %d card(s) changed, %d moved; summaries %s; first edition in %s'
          % (len(fresh), marks['new_stories'], 'y' if marks['new_stories'] == 1 else 'ies', sums['changed_cards'],
             marks['moved'], ', '.join('%s %d' % (k.replace('_', ' '), v) for k, v in sums.items()), name))
    print(priority_line(marker))
    print('issue: %s' % issue_file(day))
    return 0


def issues_dir():
    # beside seen.json, so pointing STATE elsewhere moves the saved issues too
    return os.path.join(os.path.dirname(STATE), 'issues')


# ------------------------------------------------------------------------- model spend

# What this run's model steps spent, one entry per step and issue day, in order. The
# Gemini calls are the digest's one real bill, and the scheduled run has no console, so
# the token counts it prints were lost until 2026-11-17. main() empties it; the daily run and a replay append it to
# state/usage.jsonl. A --no-save preview saves nothing, as it promises, so its calls are
# not recorded.
RUN_USAGE = []


def usage_path():
    # beside seen.json, like the saved issues
    return os.path.join(os.path.dirname(STATE), 'usage.jsonl')


@contextmanager
def metered(step, day, draft):
    """Add what draft spends inside the block to RUN_USAGE as the step for issue day, also
    when the block raises: calls billed before a failure still cost."""
    before = summary.usage_by_model(draft)
    try:
        yield
    finally:
        spent = summary.usage_since(draft, before)
        if spent:
            RUN_USAGE.append({'issue': day, 'step': step, 'models': spent})


def save_usage(kind, at, edition=None):
    """Append the run's model spend to state/usage.jsonl as one JSON line and empty
    RUN_USAGE. Tokens only, by model: dollars come from a price table when shown. A run
    that made no model call writes nothing. Returns None, or the error as text: a failed
    write never fails the run.

    kind is 'daily' or 'replay'; edition, on a daily run's line, says 'first' (the run
    that made the day's issue) or 'update' (since 2026-11-18; a line written before has
    none and is a first run)."""
    steps = RUN_USAGE[:]
    del RUN_USAGE[:]
    if not steps:
        return None
    line = {'at': at.isoformat(), 'run': kind, 'steps': steps}
    if edition:
        line['edition'] = edition
    try:
        os.makedirs(os.path.dirname(usage_path()), exist_ok=True)
        with io.open(usage_path(), 'a', encoding='utf-8', newline='\n') as f:
            f.write(json.dumps(line, sort_keys=True) + '\n')
    except OSError as e:
        return '%s: %s' % (type(e).__name__, e)
    return None


def saved_issue_days():
    d = issues_dir()
    return sorted(n[:-5] for n in os.listdir(d) if re.fullmatch(r'\d{4}-\d{2}-\d{2}\.json', n)) \
        if os.path.isdir(d) else []


def last_issue_before(day):
    """The newest saved issue's date before day, or None."""
    days = [x for x in saved_issue_days() if x < day]
    return days[-1] if days else None


def show_priority(day='latest', out=print):
    """List a saved issue's shadow marker: the counts, then every Investigate and Watch
    entry with its reasons. Reads the saved issue only; fetches nothing."""
    days = saved_issue_days()
    if day == 'latest':
        day = days[-1] if days else ''
    path = os.path.join(issues_dir(), '%s.json' % day)
    if not day or not os.path.exists(path):
        out('no saved issue for %s in %s' % (day or 'any date', issues_dir()))
        return 1
    with io.open(path, encoding='utf-8') as f:
        p = json.load(f).get('priority')
    if not p:
        out('the %s issue has no priority marker: it was saved before the marker was built' % day)
        return 1
    if p.get('error'):
        out('the %s issue\'s priority marker failed: %s' % (day, p['error']))
        return 1
    out('%s, priority marker (Investigate today shown on the daily page). Profile: %s. Compared with: %s.' % (
        day, p['profile'], 'the %s issue' % p['last_issue'] if p.get('last_issue') else 'no earlier issue'))
    out(priority_line(p))
    for o in (priority.INVESTIGATE, priority.WATCH):
        rows = [r for r in p['stories'] + p['items'] if r['outcome'] == o]
        out('')
        out('%s (%d)' % (o, len(rows)))
        for r in rows:
            tags = [x for x in ('KEV listing with no coverage yet' if r.get('kev_only') else '',
                                'unlinked item from %s' % r['source'] if 'source' in r else '',
                                'first read since the marker was built' if r.get('baseline') else '') if x]
            out('  %s%s' % (r['title'], '  [%s]' % '; '.join(tags) if tags else ''))
            for x in r['reasons']:
                out('      %s' % x)
    sc = p.get('scorecard') or {}
    if sc.get('error') or sc.get('off') or not sc:
        out('')
        out('Scorecard (version 2): %s' % ('failed: %s' % sc['error'] if sc.get('error') else 'off for this issue'))
        return 0
    out('')
    out('Scorecard (version 2, shadow), where its outcome differs from version 1 (%d)' % sc['differ'])
    for r in p['stories']:
        v = r.get('v2')
        if v and v['outcome'] != r['outcome']:
            out('  %s  [%s, was %s]' % (r['title'], v['outcome'], r['outcome']))
            for x in v['reasons']:
                out('      %s' % x)
    out('')
    out('Scorecard rows, stories with a CVE')
    for r in p['stories']:
        v = r.get('v2') or {}
        if not v.get('lines'):
            continue
        out('  %s  [%s]' % (r['title'], v['outcome']))
        for k, lines in v['lines'].items():
            out('    %s' % k)
            for x in lines:
                out('      %s' % x)
    return 0


def grouping_offer(unkeyed, posts=()):
    """What one grouping call is offered: the unlinked news items, oldest first, then the
    social posts no story claims, oldest first. X posts are never offered: their text
    comes from a Nitter instance the project does not run (the analyst, 2026-11-12, after
    a security review), and they never reach the AI summary either."""
    far = datetime.max.replace(tzinfo=timezone.utc)
    news = sorted(unkeyed, key=lambda i: (i['published'] or far, i['source'], i['title']))
    ps = sorted((p for p in posts if not p.get('mirror')), key=lambda p: (p['published'] or far, p['source'], p['link']))
    return news[:summary.GROUP_MAX_ITEMS] + ps[:summary.GROUP_MAX_POSTS]


def can_group(unkeyed, posts=()):
    """Whether a grouping call has anything to pair: a news item and at least one more
    item or post. Two news items until the posts trial (2026-11-17); one article and one
    post is now enough, since that is the pair the trial most often finds."""
    return bool(unkeyed) and len(grouping_offer(unkeyed, posts)) >= 2


def group_unlinked(unkeyed, now, log=print, posts=()):
    """AI groups among the in-scope items no rule linked: (still unlinked, groups, record).

    The model proposes which items report the same incident and the terms they share;
    summary.check_groups keeps a group only on the terms found in every item's own
    text (a term most items hold but one lacks may leave the group, since 2026-11-23).
    A group becomes a card labeled as grouped by AI, titled by the model's title when
    that is a short span of a member's headline (summary.group_title, since
    2026-11-19), else by its terms. It
    never joins a story with a key, and it is not saved as a story, so tomorrow's run
    starts from the rules again. Skipped with one line when no key is set; a failed
    call leaves every item where it was.

    posts, a trial since 2026-11-17 (the analyst: "maybe it is time to test and
    observe"): the social posts no story claims are offered after the news items. A post
    in a kept group is shown only (split_found): on the card when the group has two or
    more news items, else in the Social posts panel naming the one article it matched.
    """
    draft, why = summary.make_drafter()
    if not draft:
        log('no AI grouping: %s' % why)
        return unkeyed, [], None
    offered = grouping_offer(unkeyed, posts)
    try:
        with metered('grouping', now.strftime('%Y-%m-%d'), draft):
            found, drops = summary.propose_groups(
                [dict(i, date=day_label(i['published']) if i['published'] else '') for i in offered], draft, log)
    except summary.DraftError as e:
        log('no AI grouping: %s' % e)
        return unkeyed, [], {'groups': [], 'dropped': 0, 'dropped_detail': [], 'error': str(e)}
    groups, pairs = split_found([(g['terms'], [offered[n - 1] for n in g['items']], g.get('title'), g.get('trimmed'))
                                 for g in found], now)
    u = draft.usage
    npost = sum(1 for i in offered if i.get('social'))
    log('AI grouping: %d group(s) from %d unlinked item(s) and %d post(s), %d post(s) matched, %d proposal(s) '
        'dropped by the check; %d call(s), %d input and %d output tokens'
        % (len(groups), len(offered) - npost, npost, sum(1 for i in offered if i.get('ai_match')),
           sum(1 for x in drops if not x.get('post') and not x.get('term')),
           u['calls'], u['input'], u['output']))
    return ungrouped_after(unkeyed, groups), groups, group_record(groups, drops, pairs, offered)


def split_found(found, now):
    """(cards, pairs) from kept (terms, members) groups, members news items and posts.

    Posts are shown only, a trial from 2026-11-17: they never count as items or sources,
    never move a lane (they stay out of the card's 'posts', which the lane reads; the
    second read ran before grouping and never read them), never reach the AI summary,
    the marker or the weekly order. Each matched post is marked 'ai_match' with the terms
    it shares. A group with two or more news items is a card as before, its posts in
    'ai_posts'. A group with one news item and posts is no card: the article stays a
    single row and each post goes in the Social posts panel naming it. A found entry may
    carry a third element, the card's title, and a fourth, true when check_groups left a
    term out (make_groups)."""
    cards, pairs = [], []
    for f in found:
        terms, members, title = f[0], f[1], (f[2] if len(f) > 2 else None)
        trimmed = bool(f[3]) if len(f) > 3 else False
        news = [m for m in members if not m.get('social')]
        ps = [m for m in members if m.get('social')]
        if len(news) >= 2:
            cards.append((terms, news, ps, title, trimmed))
        elif news:
            pairs.append({'terms': list(terms), 'item': news[0], 'posts': ps})
    groups = make_groups([(t, n, title, tr) for t, n, _, title, tr in cards], now)
    for g, (_, _, ps, _, _) in zip(groups, cards):
        g['ai_posts'] = ps
        for p in ps:
            p['ai_match'] = {'terms': list(g['ai_terms']), 'card': g['id']}
    for pr in pairs:
        for p in pr['posts']:
            p['ai_match'] = {'terms': pr['terms'], 'item': pr['item']['title']}
    return groups, pairs


def ai_match_note(p):
    # ends with a period, like the card's "Grouped by AI on shared terms: X. Read the
    # headlines.", so a screen reader does not run the terms into the next label (UI review)
    return 'Matched by AI on shared terms: %s.' % ', '.join(p['ai_match']['terms'])


def make_groups(found, now):
    """Cards for kept groups, found being (terms, items) or (terms, items, title) in the
    order proposed. The title is kept when summary.group_title passes it against these
    items' headlines, checked again here so a saved title a replay or update sets again
    meets today's rule and is still in a headline on the card; else the card is titled
    by its terms joined, as every card was before 2026-11-19. The id comes from the
    terms either way, so a retitled card keeps its id and anchor."""
    groups, ids = [], set()
    for f in found:
        terms, members = f[0], f[1]
        its = sorted(members, key=lambda i: (i['published'] or now, i['source']), reverse=True)
        title = (summary.group_title(f[2], its)[0] if len(f) > 2 and f[2] else None) or ', '.join(terms)
        base = sid = 'ai-' + slug(', '.join(terms))
        n = 2
        while sid in ids:
            sid, n = '%s-%d' % (base, n), n + 1
        ids.add(sid)
        groups.append(dict({
            'id': sid, 'title': title, 'ai_terms': list(terms), 'keys': [], 'terms': [], 'kev': [],
            'learned': [], 'learned_before': [], 'is_new': True, 'seen': {},
            'first_seen': min(item_day(i, now) for i in its), 'latest': max(i['published'] or now for i in its),
            'entries': [{'item': i, 'how': 'ai', 'match': ', '.join(terms), 'where': 'title', 'alone': True}
                        for i in its]},
            # a group check_groups left a term out of: shown, never lifted to Watch (lift_ai_groups)
            **({'ai_trimmed': True} if len(f) > 3 and f[3] else {})))
    return groups


def ungrouped_after(unkeyed, groups):
    grouped = {id(e['item']) for s in groups for e in s['entries']}
    return [i for i in unkeyed if id(i) not in grouped]


def group_record(groups, drops, pairs=None, offered=None):
    # links and terms too, so a replay can set the same groups again without a model call.
    # Since the posts trial (2026-11-17) a run also saves what it offered, its matched
    # posts per card ('posts', only when there are any) and its one-article 'pairs', so a
    # replay sets the same matches again and the trial can be counted from the issues.
    rec = {'groups': [dict({'title': s['title'], 'terms': s['ai_terms'],
                            'items': [e['item']['title'] for e in s['entries']],
                            'links': [[e['item']['source'], e['item']['link']] for e in s['entries']]},
                           **({'posts': [[p['source'], p['link']] for p in s['ai_posts']]} if s.get('ai_posts') else {}),
                           **({'trimmed': True} if s.get('ai_trimmed') else {}))
                      for s in groups],
           # a term a kept group left out (check_groups, 'term') is a note, not a dropped proposal
           'dropped': sum(1 for x in drops if not x.get('term')), 'dropped_detail': drops}
    if offered is not None:
        rec['offered'] = [[i['source'], i['link']] for i in offered]
        rec['pairs'] = pair_record(pairs)
    return rec


def pair_record(pairs):
    return [{'terms': pr['terms'], 'title': pr['item']['title'], 'item': [pr['item']['source'], pr['item']['link']],
             'posts': [[p['source'], p['link']] for p in pr['posts']]} for pr in pairs or []]


def regroup(unkeyed, now, old, models=True, log=print, posts=(), linked=(), force=False, called=None):
    """A replay's AI groups: (still unlinked, groups, record or None). When the rules
    leave the same items unlinked as on the day, the saved groups are set again with no
    model call. When they leave different ones, or the day's call failed, or force is set
    (digest.py --replay DATE --regroup, for a grouping rule fix to reach a day already
    made), the items are grouped afresh (one call). With model calls off, or when that
    call fails or finds no key, a saved group is set again only if all its items are
    still unlinked. called, a list, gains True when a fresh call's groups are used, so a
    replay stamps 'regrouped' only when the regroup happened.

    A day grouped since the posts trial saved what it offered ('offered'), posts
    included, and is compared on that; its matched posts are set again with its groups. A
    day grouped before it is compared on its news items only, as before. When they are
    unchanged, or model calls are off, it keeps its groups with no posts and rebuilds as
    it was; when they changed and model calls are on, it is grouped afresh like a new
    day, posts offered.

    linked holds the (source, link) of the items a link card took (link_cards): a day
    saved before the link match offered them, so they are left out of the comparison,
    and a saved group that held one is not set again."""
    rec = old.get('ai_groups')
    linked = set(linked)
    if rec is not None and 'offered' in rec:
        before = {tuple(x) for x in rec['offered']} - linked
        now_links = {(i['source'], i['link']) for i in grouping_offer(unkeyed, posts)}
    else:
        saved_links = {tuple(x) for g in (rec or {}).get('groups', []) for x in g.get('links', [])}
        before = ({(r['source'], r['link']) for r in old.get('queue', [])} | saved_links) - linked
        now_links = {(i['source'], i['link']) for i in unkeyed}
    if (force or now_links != before or (rec or {}).get('error')) and models and can_group(unkeyed, posts):
        rest, groups, record = group_unlinked(unkeyed, now, log, posts)
        if record is not None and not record.get('error'):
            if called is not None:
                called.append(True)
            return rest, groups, record
        log('AI groups not redone; the saved groups whose items are all still unlinked are kept')
    if rec is None:
        return unkeyed, [], None
    by = {(i['source'], i['link']): i for i in unkeyed}
    by_post = {(p['source'], p['link']): p for p in posts if not p.get('mirror')}
    # a saved card keeps its saved title (a card saved before 2026-11-19 saved its terms joined)
    found = [(g['terms'], [by[tuple(x)] for x in g['links']] + [by_post[tuple(x)] for x in g.get('posts', [])
                                                                if tuple(x) in by_post], g.get('title'),
              g.get('trimmed'))
             for g in rec.get('groups', [])
             if g.get('terms') and g.get('links') and all(tuple(x) in by for x in g['links'])]
    found += [(pr['terms'], [by[tuple(pr['item'])]] + [by_post[tuple(x)] for x in pr['posts'] if tuple(x) in by_post])
              for pr in rec.get('pairs', []) if tuple(pr['item']) in by]
    groups, pairs = split_found(found, now)
    # dropped_detail is carried whole, term notes included, as the drops always were: a
    # note may outlive a card a rule has since taken an item from (code review L4)
    record = dict(rec, **group_record(groups, rec.get('dropped_detail', [])))
    if 'offered' in rec:
        record['pairs'] = pair_record(pairs)
    return ungrouped_after(unkeyed, groups), groups, record


MERGE_DROP = 'would merge two AI cards'


def extend_groups(unkeyed, now, old, models=True, log=print, posts=(), linked=()):
    """The AI groups of a day that had an afternoon update: (still unlinked, groups,
    record, whether a call was made). old is the issue as last published; its AI cards
    stay (the analyst's answers of 2026-11-17 and 2026-11-18, Q8):

    1. Each saved card is set again from its news items still unlinked and its posts
       still unclaimed. Rules come first, so a headline a rule now links to a story has
       left it for that story. A card left with fewer than two news items dissolves and
       its item goes back to the unlinked rows; update_moves marks both as moved.
    2. One call is offered the kept cards' members, then the other unlinked news items
       (an update's items before the morning's rows, oldest first within each, so the
       cap never shuts out the new ones), then the unclaimed posts, under today's caps.
    3. When that offer is the one the record says the model last saw, or model calls
       are off, no call is made and the cards and one-article pairs stand as set.
    4. Each proposal is sorted by the kept cards it touches (judge below): none, it is
       checked as today (summary.check_groups) and becomes a new card or pair; one, its
       other items join that card when each holds every one of the card's own terms,
       and the card keeps its title and terms; two or more, it is dropped as
       MERGE_DROP.

    The record is group_record's, plus 'offer': 'update'; its dropped_detail keeps the
    saved drops and adds this call's, a proposal dropped again only once, and 'offered'
    is what the model last saw."""
    rec = old.get('ai_groups') or {}
    by = {(i['source'], i['link']): i for i in unkeyed}
    by_post = {(p['source'], p['link']): p for p in posts if not p.get('mirror')}
    kept = []
    for g in rec.get('groups', []):
        if not g.get('terms') or not g.get('links'):
            continue
        news = [by[tuple(x)] for x in g['links'] if tuple(x) in by]
        if len(news) >= 2:
            kept.append({'title': g.get('title') or ', '.join(g['terms']), 'terms': list(g['terms']), 'news': news,
                         'posts': [by_post[tuple(x)] for x in g.get('posts', []) if tuple(x) in by_post],
                         'trimmed': bool(g.get('trimmed'))})
    for n, card in enumerate(kept):
        # a post saved on two cards stays on the first
        taken_posts = {id(p) for c in kept[:n] for p in c['posts']}
        card['posts'] = [p for p in card['posts'] if id(p) not in taken_posts]
    in_card = {id(m): n for n, c in enumerate(kept) for m in c['news'] + c['posts']}
    far = datetime.max.replace(tzinfo=timezone.utc)
    oldest = lambda xs, k: sorted(xs, key=lambda i: (i['published'] or far, i['source'], i[k]))
    rest = [i for i in unkeyed if id(i) not in in_card]
    news = ([m for c in kept for m in c['news']] + oldest([i for i in rest if i.get('added_at')], 'title')
            + oldest([i for i in rest if not i.get('added_at')], 'title'))
    ps = [p for c in kept for p in c['posts']] + oldest(
        [p for p in by_post.values() if id(p) not in in_card], 'link')
    offered = news[:summary.GROUP_MAX_ITEMS] + ps[:summary.GROUP_MAX_POSTS]
    fresh, drops, called, error = [], [], False, None
    # the items a link card took this run were offered before the link match existed
    same = rec.get('offered') is not None and {tuple(x) for x in rec['offered']} - set(linked) == {
        (i['source'], i['link']) for i in offered} and not rec.get('error')
    draft = None
    if models and not same and can_group(unkeyed, posts):
        draft, why = summary.make_drafter()
        if not draft:
            log('no AI grouping for the update: %s; the AI cards stand' % why)

    def judge(drafted, items, log=log):
        """(kept, dropped) for propose_groups: joins to a kept card first, as
        {'card': n, 'items': [...]}, then check_groups' new groups. items are copies,
        numbered from 1 in offered's order, so a card member is known by offered[x - 1]."""
        out, dropped, taken, others = [], [], set(), []
        card_of = lambda x: in_card.get(id(offered[x - 1])) if x in items else None
        for g in drafted or []:
            nums = g.get('items') if isinstance(g, dict) else None
            if not isinstance(nums, list) or not all(isinstance(x, int) and not isinstance(x, bool) for x in nums):
                others.append(g)
                continue
            cards = {card_of(x) for x in nums} - {None}
            if not cards:
                others.append(g)
                continue
            if len(cards) > 1:
                dropped.append({'items': [summary.item_label(items[x]) for x in sorted(set(nums)) if x in items],
                                'terms': list(g.get('terms') or []), 'why': MERGE_DROP})
                log('  group dropped (%s): %s' % (MERGE_DROP, summary.shown(' | '.join(dropped[-1]['items']), 400)))
                continue
            n = cards.pop()
            join = []
            for x in sorted(set(nums)):
                if x not in items or card_of(x) is not None or x in taken:
                    continue
                it = items[x]
                miss = next((t for t in kept[n]['terms'] if not summary.has_term(it, t)), None)
                if miss:
                    dropped.append(dict({'items': [summary.item_label(it)], 'terms': kept[n]['terms'],
                                         'why': "'%s' is not in the item, so it does not join the %s card"
                                                % (miss, kept[n]['title'])}, **({'post': True} if it.get('social')
                                                                                 else {})))
                    continue
                join.append(x)
                taken.add(x)
            if join:
                out.append({'card': n, 'items': join})
        rest_groups = [dict(g, items=[x for x in g.get('items') or [] if x not in taken])
                       if isinstance(g, dict) and isinstance(g.get('items'), list) else g for g in others]
        new, d2 = summary.check_groups(rest_groups, items, log)
        return out + new, dropped + d2

    if draft:
        try:
            with metered('grouping', now.strftime('%Y-%m-%d'), draft):
                found, drops = summary.propose_groups(
                    [dict(i, date=day_label(i['published']) if i['published'] else '') for i in offered], draft, log,
                    check=judge)
            called = True
        except summary.DraftError as e:
            log('no AI grouping for the update: %s; the AI cards stand' % e)
            found, error = [], str(e)
        for g in found:
            if g.get('card') is not None:
                for x in g['items']:
                    m = offered[x - 1]
                    kept[g['card']]['posts' if m.get('social') else 'news'].append(m)
            else:
                fresh.append((g['terms'], [offered[x - 1] for x in g['items']], g.get('title'), g.get('trimmed')))
    taken = {id(m) for c in kept for m in c['news'] + c['posts']} | {id(m) for f in fresh for m in f[1]}
    pairs = []
    for pr in rec.get('pairs', []):
        it = by.get(tuple(pr['item']))
        if it is not None and id(it) not in taken:
            ps = [by_post[tuple(x)] for x in pr.get('posts', []) if tuple(x) in by_post and id(by_post[tuple(x)])
                  not in taken]
            taken |= {id(it)} | {id(p) for p in ps}
            pairs.append((pr['terms'], [it] + ps))
    groups, made_pairs = split_found([(c['terms'], c['news'] + c['posts'], None, c['trimmed']) for c in kept]
                                     + fresh + pairs, now)
    for g, c in zip(groups, kept):
        # a kept card keeps its own title and terms, whatever a join proposed, while the
        # title is still in a headline on the card (a member a rule took may have carried it)
        g['title'] = summary.group_title(c['title'], c['news'])[0] or ', '.join(c['terms'])
        g['ai_terms'] = list(c['terms'])
    if called:
        # a proposal the model makes again at a later update, or in a replay that calls,
        # is saved once: its items and terms name it (a drop saves its items' titles, not
        # their links)
        record = dict(group_record(groups, once(list(rec.get('dropped_detail') or []) + drops, lambda x: (
            tuple(x.get('items') or []), tuple(x.get('terms') or []), bool(x.get('post')), bool(x.get('term')))),
            made_pairs, offered))
    else:
        record = dict(rec, **group_record(groups, list(rec.get('dropped_detail') or [])))
        record['pairs'] = pair_record(made_pairs)
        if error:
            record['error'] = error
    record['offer'] = 'update'
    log('AI grouping, update: %d card(s) kept from the edition before, %d new, %d pair(s); %s' % (
        len(kept), len(groups) - len(kept), len(made_pairs),
        '1 call, %d proposal(s) dropped by the check' % sum(1 for x in drops if not x.get('post') and not x.get('term'))
        if called else
        'no call (%s)' % ('the offer is unchanged' if same else error if error else
                          'model calls off' if not models else 'no model key, or nothing to group')))
    return ungrouped_after(unkeyed, groups), groups, record, called


# ----------------------------------------------------------------- the second read

BODY_TIMEOUT = 12
BODY_LIMIT = 1_500_000      # bytes of a page read; article text comes early
BODY_MIN = 200              # less text than this is a paywall or a script page, not an article
# each pattern below is paired with the opener tag_blocks needs to run it in linear time on a
# page up to BODY_LIMIT; the skipped names are written once, so the two cannot drift apart
BODY_SKIP_NAMES = 'script|style|noscript|nav|header|footer|aside|form|svg|figure'
BODY_SKIP = re.compile(r'<(%s)\b[^>]*>.*?</\1\s*>' % BODY_SKIP_NAMES, re.S | re.I)
BODY_SKIP_OPEN = re.compile(r'<(%s)\b' % BODY_SKIP_NAMES, re.I)
ARTICLE_RE = re.compile(r'<article\b[^>]*>(.*?)</article\s*>', re.S | re.I)
ARTICLE_OPEN = re.compile(r'<article\b', re.I)
PARA_RE = re.compile(r'<p\b[^>]*>(.*?)</p\s*>', re.S | re.I)
PARA_OPEN = re.compile(r'<p\b', re.I)


PAGE_DEADLINE = 30         # seconds for a whole page, as FEED_DEADLINE is a feed's


def public_web(url):
    """True for an http(s) address whose host resolves only to public addresses: a page
    read never reaches this machine's own services or the home network, whatever a feed
    link or a redirect names (the link match's security review, 2026-11-20). What it
    leaves out: a host that resolves to a public address here and to a private one at
    the fetch a moment later. The lookup has no timeout of its own, and behind a proxy
    that resolves names for this machine every page read would fail here."""
    try:
        p = urllib.parse.urlsplit(url or '')
        host = p.hostname
    except ValueError:
        return False
    if p.scheme.lower() not in ('http', 'https') or not host:
        return False
    if '@' in p.netloc or '\\' in p.netloc:
        # urllib connects to a netloc's whole 'user@host', where urlsplit reads only
        # 'host' (security review, 2026-12-02, L4): an address with either is refused
        return False
    try:
        addrs = {i[4][0] for i in socket.getaddrinfo(host, None)}
        return bool(addrs) and all(ipaddress.ip_address(a.split('%')[0]).is_global for a in addrs)
    except (OSError, ValueError, UnicodeError):
        return False


class PublicRedirect(urllib.request.HTTPRedirectHandler):
    """Follows a page's or a feed's redirect only to a public web address (public_web);
    any other is refused, which urllib then raises as an HTTPError."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not public_web(newurl):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


PAGE_OPENER = urllib.request.build_opener(PublicRedirect)


def fetch_page(url, timeout=BODY_TIMEOUT, limit=BODY_LIMIT, info=None, deadline=PAGE_DEADLINE):
    """A page's HTML, its first limit bytes. info, when given, gets 'url': the address
    after redirects. Only public web addresses are read, redirects included, and the
    whole body has deadline seconds, so a server sending a byte at a time fails like any
    other error (the link match's security review, 2026-11-20, as fetch for feeds). What
    the deadline does not cover, as in fetch: a server that stalls inside its handshake
    or headers is held only by the per-read timeout."""
    if not public_web(url):
        raise ValueError('not a public web address')
    req = urllib.request.Request(url, headers={'User-Agent': UA, 'Accept': 'text/html,application/xhtml+xml'})
    end = time.monotonic() + deadline
    chunks, size = [], 0
    with PAGE_OPENER.open(req, timeout=timeout) as r:
        ctype = r.headers.get('Content-Type', '') or ''
        if 'html' not in ctype.lower():
            raise ValueError('not an HTML page (%s)' % (ctype or 'no type'))
        while size < limit:
            if time.monotonic() > end:
                raise TimeoutError('no full page in %d s' % deadline)
            b = r.read1(min(65536, limit - size))
            if not b:
                break
            size += len(b)
            chunks.append(b)
        charset = r.headers.get_content_charset() or 'utf-8'
        if info is not None:
            info['url'] = r.geturl()
    return b''.join(chunks).decode(charset, errors='replace')


def article_paras(page):
    """The paragraphs article_text reads, as (HTML, plain text) pairs: scripts,
    navigation, headers, footers and asides cut first, paragraphs under 40 characters
    (bylines, share buttons) skipped. The <article> with the most paragraph text is used
    when it holds at least half the page's: some sites (The Hacker News) put the story in
    a plain div and use <article> only for related-post cards, so the whole page is read
    then."""
    page, kept, last = page or '', [], 0
    for m in tag_blocks(BODY_SKIP, BODY_SKIP_OPEN, page):
        kept += [page[last:m.start()], ' ']
        last = m.end()
    page = ''.join(kept) + page[last:]

    def paras(scope):
        out = []
        for p in (m.group(1) for m in tag_blocks(PARA_RE, PARA_OPEN, scope)):
            t = clean(p, inline=True)
            if len(t) >= 40:
                out.append((p, t))
        return out

    def size(ps):
        return len(' '.join(t for _, t in ps))
    whole = paras(page)
    best = max((paras(m.group(1)) for m in tag_blocks(ARTICLE_RE, ARTICLE_OPEN, page)), key=size, default=[])
    return best if 2 * size(best) >= size(whole) else whole


def article_text(page):
    """An article page's paragraphs as plain text (article_paras), cut to what the
    second read sends."""
    return ' '.join(t for _, t in article_paras(page))[:summary.READ_BODY_MAX]


# Links an article gives in its own paragraphs (the link match, 2026-11-19).
# [^<>], not [^>]: a tag never holds '<', and a page of unclosed '<a ' starts no longer
# scans to its end once per start (the security review, 2026-11-20: 96 KB took 12 s)
HREF_RE = re.compile(r'''<a\b[^<>]*?\shref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'<>]+))''', re.I)
LINK_TAG_RE = re.compile(r'<link\b[^<>]*>', re.I)
ATTR_RE = re.compile(r'''\b(rel|href)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))''', re.I)
LINKS_MAX = 40          # links kept from one page
LINK_URL_MAX = 500      # a longer address is not an article's


def site(url):
    """The site an address belongs to: its host without 'www.', cut to the registered
    name (cloud.google.com and blog.google.com are both google.com; a two-letter country
    domain under co, com, org, net, gov or ac keeps three labels)."""
    try:
        host = (urllib.parse.urlsplit(url or '').hostname or '').lower()
    except ValueError:
        return ''
    labels = [x for x in host.split('.') if x]
    if labels[:1] == ['www']:
        labels = labels[1:]
    if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in ('co', 'com', 'org', 'net', 'gov', 'ac'):
        return '.'.join(labels[-3:])
    return '.'.join(labels[-2:])


def link_form(url):
    """One form for an address, so two spellings of the same page compare equal: scheme,
    'www.', query, fragment, case and a trailing slash are ignored. '' for no address."""
    try:
        p = urllib.parse.urlsplit((url or '').strip())
        host = (p.hostname or '').lower()
    except ValueError:
        return ''
    if not host:
        return ''
    if host.startswith('www.'):
        host = host[4:]
    return host + re.sub(r'/+$', '', p.path or '').lower()


def page_parts(page, at):
    """What the link match keeps from an article page fetched at address at (after
    redirects): its text as article_text reads it, the address, its canonical address
    when that is on the same site, and up to LINKS_MAX outbound links. Links are read only
    from the paragraphs article_text keeps, before the text is cut, so navigation,
    headers, footers, asides and short lines never count; each is resolved against the
    page's address, and only http(s) links to another site are kept, one per page form."""
    raw = page or ''
    paras = article_paras(raw)
    here = site(at)
    out, seen = [], set()
    for p, _ in paras:
        for m in HREF_RE.finditer(p):
            href = html.unescape(next(g for g in m.groups() if g is not None)).strip()
            try:
                u = urllib.parse.urljoin(at, href)
            except ValueError:
                continue
            f = link_form(u)
            if (not re.match(r'https?://', u, re.I) or len(u) > LINK_URL_MAX or not f or f in seen
                    or site(u) == here):
                continue
            seen.add(f)
            out.append(u)
            if len(out) >= LINKS_MAX:
                break
        if len(out) >= LINKS_MAX:
            break
    canonical = None
    for tag in LINK_TAG_RE.findall(raw):
        attrs = {m.group(1).lower(): next(g for g in m.groups()[1:] if g is not None) for m in ATTR_RE.finditer(tag)}
        if (attrs.get('rel') or '').lower().split() == ['canonical'] and attrs.get('href'):
            try:
                c = urllib.parse.urljoin(at, html.unescape(attrs['href']).strip())
            except ValueError:
                break
            if re.match(r'https?://', c, re.I) and len(c) <= LINK_URL_MAX and site(c) == here:
                canonical = c
            break
    return {'text': ' '.join(t for _, t in paras)[:summary.READ_BODY_MAX], 'at': at, 'canonical': canonical,
            'out': out}


# One run's fetched pages, by address, so the article ids, the link match and the second
# read share a download: set to a dict for a run (page_cache), None otherwise.
PAGE_CACHE = None


@contextmanager
def page_cache():
    global PAGE_CACHE
    PAGE_CACHE = {}
    try:
        yield
    finally:
        PAGE_CACHE = None


def load_page(it):
    """page_parts for an item's page, or {'why': reason}. Never raises. Posts are their
    own text, and a link that is not http or https is never fetched. Inside page_cache a
    page that was read is not fetched again that run; a failed one is tried again by the
    next step that wants it, as the second read did before the cache."""
    if it.get('social'):
        return {'why': 'a post'}
    link = it.get('link') or ''
    if not re.match(r'https?://', link, re.I):
        return {'why': 'no web link'}
    cache = PAGE_CACHE
    if cache is not None and link in cache:
        return cache[link]
    try:
        info = {}
        page = fetch_page(link, info=info)
        got = page_parts(page, info.get('url') or link)
    except Exception as e:
        got = {'why': '%s: %s' % (type(e).__name__, str(e)[:120])}
    if cache is not None and 'why' not in got:
        cache[link] = got
    return got


def load_body(it):
    """(article text, None) or ('', why). Never raises (load_page)."""
    got = load_page(it)
    if 'why' in got:
        return '', got['why']
    if len(got['text']) < BODY_MIN:
        return '', 'no article text on the page'
    return got['text'], None


def lane_check_items(stories, unkeyed, keys):
    """The items whose own words put a story, or themselves, under Reported exploitation
    or its Supply chain group today: the ones the second read checks. Counted the way
    today_lane counts, so a loosely joined headline that did not move its story is not
    asked about."""
    out, seen = [], set()

    def add(it, places=True):
        k = (it['source'], it['link'])
        if k not in seen and item_hits(it, keys, places) & set(REPORTED):
            seen.add(k)
            out.append(it)
    for s in stories:
        if s.get('is_new') and kev_only(s):
            continue
        if story_lane(s, keys)[0] not in REPORTED:
            continue
        entries = counted_entries(s)
        for it in [e['item'] for e in entries] + list(s.get('posts') or []):
            add(it, not has_id(s.get('keys'), keys))
    # the soft-joined attack reports joined_reports counts as a change (code review,
    # 2026-11-17: they were counted but never read), after the lane's own items
    for s in stories:
        if not s.get('is_new') and has_id(s.get('keys'), keys):
            for it in joined_items(s, keys):
                add(it, False)
    for it in unkeyed:
        if lane_for([it], keys)[0] in REPORTED:
            add(it)
    return out


READ_NOTES = {'no attack': 'AI second read: no attack reported', 'unclear': 'AI second read: unclear whether anyone was attacked'}


def read_note(v):
    moved = ''
    if v.get('moved'):
        moved = ('; moved to Attackers probing' if v.get('to') == 'probing'
                 else '; moved out of Reported exploitation')
    return "%s, citing '%s' in the %s%s" % (READ_NOTES[v['verdict']], v['quote'],
                                            'article' if v['where'] == 'article' else 'feed text', moved)


# The words that stop a 'no attack' verdict moving its item out: a lane phrase for attacks
# or probing, a supply chain phrase, 'in the wild', or a honeypot word in the verdict's own
# quote means the quote itself reports attackers at work, and a model's 'no attack' is then
# not enough to move it out. Since 2026-11-18 a quote held only by probing phrases, or by
# a trap's words (SENSOR_WORDS), moves the item to Attackers probing instead (read_moves);
# the rest keep it where it is. Bare 'attack' and 'exploit' are not guard
# words: they would hold three of the seven right moves in the 13 saved verdicts (the
# code review, 2026-11-17, which added the supply chain phrases, 'in attacks' and
# 'compromised'; none of them changes the 13).
GUARD_EXTRA = ('canary', 'canaries', 'in attacks', 'compromised')

# Lane words that are not guard words. The bare noun 'exploitation' names the activity as
# often as it reports it, and the model quotes the sentence that put the item in the lane:
# BleepingComputer's Project Zero piece read as an attack report on 'in response to
# AI-accelerated vulnerability discovery and exploitation', the read quoted that sentence
# with 'no attack', and the word held it (the analyst, 2026-11-17: it "shouldn't have made
# it to reported exploitation"). Over the 13 saved verdicts dropping it moves only that
# one: Node-RED's wrong verdict and Apple's patch note still hold on 'in the wild'. The
# price: a wrong 'no attack' quoting a sentence whose only attack word is the noun ('the
# exploitation of a now-patched flaw') now moves. 'exploitation' stays a lane and scope
# word.
GUARD_SKIP = ('exploitation',)


def read_guard(keys):
    words = (keys['lanes']['exploited'] + keys['lanes']['probing'] + keys['scope']['supply_chain_signals']
             + keys['scope']['exploitation_signals'] + list(GUARD_EXTRA))
    words = [w for w in words if w.lower() not in GUARD_SKIP]
    return re.compile('|'.join(word_re(w) for w in sorted(words, key=len, reverse=True)))


# A honeypot, sensor or canary word in a held quote: the quote describes attackers trying
# against a trap, which the analyst reads as probing (the KEV and telemetry rulings of
# 2026-11-01), so the item goes to Attackers probing rather than staying put (read_moves).
# Bare 'canary' is not one: 'Chrome Canary' and 'stack canary' are common in exploit news
# (the code review, 2026-11-18), so only a trap's phrasing counts; bare 'canary' still holds.
SENSOR_WORDS = ('honeypot', 'honeynet', 'sensor network', 'our sensors', 'our canary', 'our canaries',
                'canary network', 'canary hosts', 'canary systems')


def words_re(words):
    return re.compile('|'.join(word_re(w) for w in sorted(words, key=len, reverse=True)))


def read_moves(record, keys):
    """{(source, link): None or (words, where)} for each item the second read moves out of
    Reported exploitation: None to the lane its other words give, (words, where) to
    Attackers probing on those words of the verdict's quote. Marks each moved verdict in
    the record ('moved', and 'to': 'probing').

    A 'no attack' verdict whose quote has no word of read_guard moves out (the analyst,
    2026-11-17, reversing the Nov 1 rule that the read only flags). One whose quote holds
    guard words moves to Attackers probing (since 2026-11-18) when those words are all
    probing phrases, or when one is a honeypot, sensor or canary phrase (SENSOR_WORDS), so
    long as the quote has no 'in the wild', 'in attacks', 'under (active) attack', supply chain phrase or victim
    word (lanes.telemetry_victim_words, as for a sensor network's own items): the Docker
    Hub keys study of Nov 18 ('300 honeypot images') and VulnCheck's canary sighting of
    Nov 2 ('one of our canaries caught an attacker exploiting') sat under Reported
    exploitation with the read's doubt on them, and the Nov 16 shadow review put them under
    Attackers probing. Any other guard word holds the item where it is.

    Over the 13 'no attack' verdicts saved Nov 2 to 17 it moves 8 out, all rightly
    (marketing and research pieces, a podcast post, the SignDrop post, and since bare
    'exploitation' left the guard, Project Zero's policy change), moves the 2 honeypot
    and canary sightings to probing, and keeps 3: SecurityWeek's Node-RED piece, where
    the verdict was wrong ('successful in-the-wild exploitation'), Apple's patch note, and
    a sponsored post that should have moved and did not (Left out by its URL since
    2026-11-17)."""
    guard = read_guard(keys)
    probe = words_re(keys['lanes']['probing'] + list(SENSOR_WORDS))
    sensor = words_re(SENSOR_WORDS)
    hold = words_re([w for w in keys['scope']['exploitation_signals'] if w.lower() not in GUARD_SKIP]
                    + keys['scope']['supply_chain_signals'] + ['in attacks', 'under attack', 'under active attack']
                    + keys['lanes'].get('telemetry_victim_words', []))
    out = {}
    for v in (record or {}).get('items') or []:
        v.pop('moved', None)
        v.pop('to', None)
        if v.get('verdict') != 'no attack':
            continue
        quote = v.get('quote') or ''
        low = quote.lower()
        if len(low) != len(quote):  # a character whose lower case is longer: quote from low
            quote = low
        hits = list(guard.finditer(low))
        key = (v['source'], v['link'])
        if not hits:
            v['moved'] = True
            out[key] = None
        elif not hold.search(low) and (sensor.search(low) or all(probe.fullmatch(m.group(0)) for m in hits)):
            m = sensor.search(low) or hits[0]
            v['moved'], v['to'] = True, 'probing'
            out[key] = (quote[m.start():m.end()], 'article' if v.get('where') == 'article' else 'feed text')
    return out


def apply_read_moves(moves, stories, unkeyed):
    """Flag the moved items wherever this run holds them (story entries, posts beside a
    story, unlinked items), so lane_detail drops their attack and supply chain readings
    and every lane, the marker and the saved 'exploited_by' follow. An item moved to
    Attackers probing also carries the quote's words (read_probing), which lane_detail
    reads as its probing reason."""
    n = 0
    for it in [e['item'] for s in stories for e in s['entries']] + \
              [p for s in stories for p in s.get('posts') or []] + list(unkeyed):
        key = (it['source'], it['link'])
        if key in moves and not it.get('read_no_attack'):
            it['read_no_attack'] = True
            if moves[key]:
                # a post's reason says 'in the post', as its other lane reasons do
                it['read_probing'] = [moves[key][0], 'post' if it.get('social') else moves[key][1]]
            n += 1
    return n


def add_lane_check(data, items, draft, log=print, fetcher=None, old=None):
    """The second read (read_items) saved as data['lane_check'], with a note on every
    item the read doubts (add_read_notes)."""
    record = read_items(items, draft, log, fetcher, old, day=data['date'])
    data['lane_check'] = record
    add_read_notes(data, record)
    return record


def read_items(items, draft, log=print, fetcher=None, old=None, day=''):
    """The second read: fetch each item's article, ask once whether each reports a real
    attack, and keep the verdicts whose quote is in the item. Since 2026-11-17 a 'no
    attack' verdict whose quote passes read_guard moves its item out of Reported
    exploitation, and since 2026-11-18 one whose quote holds only probing or trap words
    moves it to Attackers probing (read_moves); the quote check and the guard are the two gates beside
    the model, and every other verdict is a note for the analyst.

    old is the day's saved read, in a replay: an item it has a verdict for keeps that
    verdict and is neither fetched nor sent again. draft may then be None (model calls
    off), and the items with no saved verdict are listed as not read. day is the issue's
    date, under which the call's tokens go in the run's model spend (metered)."""
    fetcher = fetcher or load_body
    record = {'read': 0, 'fetched': 0, 'not_fetched': [], 'items': [], 'dropped': [], 'not_read': [], 'error': None}
    if not items:
        return record
    was = {(v['source'], v['link']): v for v in (old or {}).get('items', [])}
    was_nf = {(x['source'], x['title']): x for x in (old or {}).get('not_fetched', [])}
    again = [it for it in items if (it['source'], it['link']) in was]
    todo = [it for it in items if (it['source'], it['link']) not in was]
    for it in again:
        record['items'].append(dict(was[(it['source'], it['link'])]))
        nf = was_nf.get((it['source'], it['title']))
        if nf:
            record['not_fetched'].append(dict(nf))
        elif not it.get('social'):
            record['fetched'] += 1
    drops = []
    if todo and draft is None:
        record['not_read'] = [{'source': it['source'], 'title': it['title'] or it['summary'][:80]} for it in todo]
    elif todo:
        news = [it for it in todo if not it.get('social')]
        with ThreadPoolExecutor(max_workers=8) as pool:
            bodies = dict(zip((id(i) for i in news), pool.map(fetcher, news)))
        offered = []
        for it in todo:
            text, why = bodies.get(id(it), ('', None))
            if why and not it.get('social'):
                record['not_fetched'].append({'source': it['source'], 'title': it['title'], 'why': why})
            offered.append(dict(it, body=text))
        record['fetched'] += sum(1 for it in offered if it['body'])
        try:
            with metered('second_read', day, draft):
                kept, drops, rest = summary.second_read(offered, draft, log)
        except summary.DraftError as e:
            record['error'] = str(e)
            log('no second read: %s' % e)
            kept, rest = [], offered
            if not again:
                return record
            # the kept verdicts stand; the items the failed call was for were not read
            record['not_read'] = [{'source': it['source'], 'title': it['title'] or it['summary'][:80]}
                                  for it in offered]
        if not record['error']:
            record['dropped'] = drops
            record['not_read'] = [{'source': it['source'], 'title': it['title'] or it['summary'][:80]} for it in rest]
            for v in kept:
                it = offered[v['item'] - 1]
                record['items'].append({'source': it['source'], 'title': it['title'] or it['summary'][:160],
                                        'link': it['link'], 'verdict': v['verdict'], 'quote': v['quote'],
                                        'where': v['where'], 'why': v['why']})
            record['read'] = len(offered) - len(rest)
    record['read'] += len(again)
    # in the items' own order (since 2026-11-17 the unlinked items before AI grouping, so
    # a replay of an older day with AI groups may order its record differently)
    order = {(it['source'], it['link']): n for n, it in enumerate(items)}
    record['items'].sort(key=lambda v: order.get((v['source'], v['link']), len(order)))
    t_order = {(it['source'], it['title']): n for n, it in reversed(list(enumerate(items)))}
    record['not_fetched'].sort(key=lambda x: t_order.get((x['source'], x['title']), len(t_order)))
    doubts = sum(1 for v in record['items'] if v['verdict'] != 'attack')
    u = draft.usage if draft is not None else {'calls': 0, 'input': 0, 'output': 0}
    log('second read: %d item(s) read%s, %d with article text, %d doubt(s), %d dropped by the check; %d call(s), '
        '%d input and %d output tokens' % (record['read'], ', %d kept from the day' % len(again) if old is not None
                                           else '', record['fetched'], doubts, len(drops), u['calls'],
                                           u['input'], u['output']))
    return record


def add_read_notes(data, record):
    """A note on every headline, row and post the second read doubts; a moved item's
    note says it was moved."""
    notes = {(v['source'], v['link']): read_note(v) for v in record.get('items', []) if v['verdict'] != 'attack'}
    for r in note_targets(data):
        n = notes.get((r['source'], r['link']))
        if n and n not in r.setdefault('notes', []):
            r['notes'].append(n)


def note_targets(data):
    """Every headline, row and post on the issue page, for notes keyed by source and link."""
    for ln in data['lanes']:
        for c in ln['cards']:
            yield from c['items']
            yield from c.get('social', [])
        yield from ln['compact']
    yield from data.get('social', [])


def second_read(stories, unkeyed, keys, log=print, old=None, models=True, day=''):
    """The second read's record for this run's items under Reported exploitation, or None
    when there is none: no key set, or a replay of a day that had none with model calls
    off. In a replay (old is the day's issue) the saved verdicts are kept, and a model is
    asked only about items with no saved verdict: new to the lane, or left unread or
    dropped by the quote check on the day. A day that had no second read gets one, with
    today's article text, when model calls are on. Runs before the marker and the lanes
    since 2026-11-17, so its moves reach both and the saved story state."""
    items = lane_check_items(stories, unkeyed, keys)
    if old is not None:
        saved = old.get('lane_check')
        was = {(v['source'], v['link']) for v in (saved or {}).get('items', [])}
        if saved is None and not models:
            return None
        draft = None
        if models and any((it['source'], it['link']) not in was for it in items):
            draft, why = summary.make_drafter()
            if not draft:
                log('second read: no model for the items the day did not read: %s' % why)
                if saved is None:
                    return None
        return read_items(items, draft, log, old=saved or {}, day=day)
    if not models:
        return None
    draft, why = summary.make_drafter()
    if not draft:
        log('no second read: %s' % why)
        return None
    return read_items(items, draft, log, day=day)


def once(xs, key):
    """xs in order, each key's first only."""
    seen, out = set(), []
    for x in xs:
        k = key(x)
        if k not in seen:
            seen.add(k)
            out.append(x)
    return out


def read_label(it):
    """What a second-read drop calls its item (summary.check_reads): its headline, or a
    post's text cut short."""
    return it.get('title') or (it.get('summary') or '')[:80]


def read_drop_key(x):
    """A second-read drop's item. A drop names its item by title only, not by link, so
    the title is the key; a drop naming no item (one outside the list) is kept whole."""
    return ('title', x['title']) if x.get('title') else ('whole', json.dumps(x, sort_keys=True))


def dropped_items(dropped, items):
    """The (source, link) of each item whose second-read verdict the quote check dropped,
    found among items by the title the drop names."""
    titles = {x['title'] for x in dropped or [] if x.get('title')}
    return {(it['source'], it['link']) for it in items if read_label(it) in titles}


def read_count(rec, items):
    """How many items a second-read record has read, counted from the record: each item
    with a verdict, and each whose verdict the quote check dropped, once. A drop is found
    among items by its title; one whose item has left the lane counts by its title,
    unless that title is a verdict's."""
    keys = {(v['source'], v['link']) for v in rec.get('items', [])}
    titles = {t for v in rec.get('items', []) for t in (v['title'], v['title'][:80])}
    by_label = {}
    for it in items:
        by_label.setdefault(read_label(it), (it['source'], it['link']))
    more = set()
    for x in rec.get('dropped') or []:
        t = x.get('title')
        if not t:
            continue
        k = by_label.get(t)
        if k is None and t in titles:
            continue
        more.add(k or ('title', t))
    return len(keys | more)


def update_read(items, saved, models, log, day, update):
    """The second read of a day that had an afternoon update (build_issue's update):
    every verdict saved, the record last published (saved) stands, also for an item no
    longer under Reported exploitation, and only the items not read yet are read, at
    most summary.READ_MAX_ITEMS (B5, C6). An item whose verdict the quote check dropped
    was read: it is neither read nor fetched again (the analyst's answer, and C7). The
    items an earlier run left unread, past the cap or because its call failed, are read
    now. The drops and the pages not fetched are merged with the saved ones, each once
    (read_drop_key, (source, title)), and 'read' is counted from the merged record
    (read_count), so neither a second update nor a replay with model calls on counts an
    item twice. 'fetched' adds this run's pages: an item an earlier run left unread has
    its page fetched, and counted, again.

    lane_check.by_run gains this run's {'at', 'read'} at an update (update['at']); the
    first update first records the morning's. A replay of the day (update['at'] None)
    keeps by_run as saved. None when there is no record: no read in the morning and
    none now. Sets update['read'] to the items read now, for the run log."""
    at = update.get('at')
    was = {(v['source'], v['link']) for v in (saved or {}).get('items', [])}
    # a drop names only a title, so an item this run added, which no earlier run can have
    # dropped, is left out of the match: another outlet's same headline is still read
    earlier = [it for it in items if it.get('added_at') != at] if at else items
    was |= dropped_items((saved or {}).get('dropped'), earlier)
    todo = [it for it in items if (it['source'], it['link']) not in was]
    draft = None
    if todo and models:
        draft, why = summary.make_drafter()
        if not draft:
            log('second read: no model for the %d item(s) not read yet: %s' % (len(todo), why))
    update['read'] = 0
    if saved is None and draft is None:
        return None
    fresh = read_items(todo, draft, log, day=day)
    rec = json.loads(json.dumps(saved)) if saved else {'read': 0, 'fetched': 0, 'not_fetched': [], 'items': [],
                                                        'dropped': [], 'not_read': [], 'error': None}
    order = {(it['source'], it['link']): n for n, it in enumerate(items)}
    rec['items'] = sorted(rec.get('items', []) + fresh['items'],
                          key=lambda v: order.get((v['source'], v['link']), len(order)))
    rec['fetched'] = rec.get('fetched', 0) + fresh['fetched']
    rec['not_fetched'] = once(list(rec.get('not_fetched') or []) + fresh['not_fetched'],
                              lambda x: (x.get('source'), x.get('title')))
    rec['dropped'] = once(list(rec.get('dropped') or []) + fresh['dropped'], read_drop_key)
    rec['read'] = read_count(rec, items)
    # the items still without a verdict: the ones past the cap, or every one when no
    # model was asked; a run that made no call keeps the saved error
    rec['not_read'] = fresh['not_read']
    if draft is not None:
        rec['error'] = fresh['error']
        if fresh['error'] and not fresh['not_read']:
            # read_items stops before listing them when the call fails; listed here, as
            # a replay with model calls off lists them
            rec['not_read'] = [{'source': it['source'], 'title': it['title'] or it['summary'][:80]} for it in todo]
    update['read'] = fresh['read']
    if at:
        rec['by_run'] = list(rec.get('by_run') or [{'at': update.get('first'), 'read': (saved or {}).get('read', 0)}])
        rec['by_run'].append({'at': at, 'read': fresh['read']})
    return rec


def add_summaries(data, week=False):
    """The cited AI summary on each card and, for a saved issue, the week in brief.
    Skipped with one line when no key is set; summary.py has the rules."""
    draft, why = summary.make_drafter()
    if not draft:
        print('no AI summary: %s' % why)
        return
    with metered('summary', data['date'], draft):
        cards, kept, dropped, stopped = summary.add_to_issue(data, draft)
    if week and not stopped:
        days, saved = load_issues(data)
        with metered('week_brief', data['date'], draft):
            data['week_brief'] = summary.week_brief(issue.build_weekly(saved, data['date']), draft)
    u = draft.usage
    print('AI summary: %d card(s), %d sentence(s) kept, %d dropped by the check; %d call(s), %d input and '
          '%d output tokens%s' % (cards, kept, dropped, u['calls'], u['input'], u['output'],
                                  ' (%s)' % ', '.join(u['models']) if u.get('models') else ''))


def load_issues(data):
    """(every saved issue date, newest first; {date: issue data} for the dates whose page
    exists), with data standing in for its own date."""
    days = sorted((n[:-5] for n in os.listdir(issues_dir()) if re.fullmatch(r'\d{4}-\d{2}-\d{2}\.json', n))
                  if os.path.isdir(issues_dir()) else [], reverse=True)
    if data['date'] not in days:
        days = sorted(days + [data['date']], reverse=True)
    saved = {data['date']: data}
    for day in days:
        if day != data['date'] and os.path.exists(os.path.join(OUTDIR, '%s.html' % day)):
            with io.open(os.path.join(issues_dir(), '%s.json' % day), encoding='utf-8') as f:
                saved[day] = json.load(f)
    return days, saved


def issue_file(day):
    return os.path.join(issues_dir(), '%s.json' % day)


def issue_files(data, pages):
    """The commit's files for an issue: its data first, then every page render_pages
    gave, which keep their '\\n' line endings."""
    return ([(issue_file(data['date']), json.dumps(data, indent=1, ensure_ascii=False))]
            + [(path, text, '') for path, text in pages.items()])


def write_issue(data, stories=None):
    """Save the issue's data with its pages, the weekly issue and the list of issues, as
    one commit, then the desk.

    The data files are the source for the weekly issue and for re-rendering; the HTML
    is only ever built from them. stories is the story state the run is about to save,
    for the research layer; by default the saved one. Every page is rendered before the
    first file is replaced (render_pages).
    """
    pages, removals, layer = render_pages(data, stories)
    commit(issue_files(data, pages), removals)
    write_desk(layer, data)


def saved_days():
    """The dates of the saved issues, oldest first."""
    return sorted(n[:-5] for n in os.listdir(issues_dir()) if re.fullmatch(r'\d{4}-\d{2}-\d{2}\.json', n)) \
        if os.path.isdir(issues_dir()) else []


REPORT_PAGE_TROUBLE = ('published reports: left off', 'report pages: not written')


def refresh_pages():
    """Rewrite the pages the newest issue's run wrote (its page and Left out page, the
    daily pages of its week and the week before, the week pages, weekly.html, the list of
    issues and the report pages, then the desk) from its saved data and the reports
    published now. The analyst, 2026-11-30: the news pull and triage should be separate
    from report publishing. Report pages were rendered only by a news run, so a report
    published after the 5 PM run showed its old version until 9 AM; cve-publish-report
    runs this after a push instead. Like --rerender, nothing is fetched and no AI summary
    is drafted; it saves no story or seen state of its own, though it holds the run lock
    and may finish a stopped run's write first (locked). Issues before that keep the
    pages their own runs wrote.

    The success line, 'refreshed the pages of', is what cve-publish-report reads, so it
    prints only when every published report got its page: a published index that cannot
    be read stops the refresh before anything is written (rendering it would remove every
    report page), and a report page left off returns 1. A page added to what a run writes
    belongs in render_pages, so this refresh writes it too."""
    days = saved_days()
    if not days:
        print('no saved issues in %s' % issues_dir())
        return 1
    why = published.index_problem(published.repo_dir(analysis=research.analysis_dir()))
    if why:
        print('not refreshed: %s; no page was written' % why)
        return 1
    trouble = []

    def log(msg):
        print(msg)
        if msg.startswith(REPORT_PAGE_TROUBLE) or (msg.startswith('report page ') and 'left off' in msg):
            trouble.append(msg)
    os.makedirs(OUTDIR, exist_ok=True)
    write_pages(load_issue(days[-1]), log=log)
    if trouble:
        print('not refreshed in full: %s' % trouble[0])
        return 1
    print('refreshed the pages of %s, with its week and the week before, the report pages, weekly.html and '
          'index.html' % days[-1])
    return 0


def rerender():
    """Rewrite the pages of every saved issue from its saved data, oldest first, so the
    weekly issue and the list of issues end as of the newest. For a change of look: no
    feed is fetched, no AI summary is drafted (the saved ones are reused), no state
    is touched."""
    days = saved_days()
    if not days:
        print('no saved issues in %s' % issues_dir())
        return 1
    os.makedirs(OUTDIR, exist_ok=True)
    for day in days:
        with io.open(os.path.join(issues_dir(), '%s.json' % day), encoding='utf-8') as f:
            write_pages(json.load(f))
    print('re-rendered %d issue(s), %s to %s, with the week pages, weekly.html and index.html'
          % (len(days), days[0], days[-1]))
    return 0


def load_issue(day):
    with io.open(os.path.join(issues_dir(), '%s.json' % day), encoding='utf-8') as f:
        return json.load(f)


def code_version():
    """The repo's commit, marked when this folder has uncommitted changes, or None when
    git cannot say. Stamped on replayed issues, so a page says which rules made it."""
    try:
        head = subprocess.run(['git', 'rev-parse', '--short', 'HEAD'], cwd=HERE, capture_output=True, text=True,
                              timeout=10)
        if head.returncode or not head.stdout.strip():
            return None
        dirty = subprocess.run(['git', 'status', '--porcelain', '--', '.'], cwd=ROOT, capture_output=True,
                               text=True, timeout=10)
        return head.stdout.strip() + (' plus uncommitted changes' if dirty.stdout.strip() else '')
    except (OSError, subprocess.SubprocessError):
        return None


def placements(data):
    """{(source, link): (title, set of places)} for every headline and row on an issue,
    a place being a lane's name or 'Left out'."""
    out = {}

    def put(r, where):
        out.setdefault((r['source'], r['link']), (r['title'], set()))[1].add(where)
    for ln in data['lanes']:
        for c in ln['cards']:
            for r in c['items']:
                put(r, ln['name'])
        for r in ln['compact'] + ln.get('rollups', []):
            put(r, ln['name'])
    for g in data.get('left_out', []):
        for r in g['items']:
            put(r, 'Left out')
    return out


def moves(old, new):
    """The items placed differently from the morning's issue: (title, source, link,
    before, after), places joined with ' and ', 'not shown' when an item is on one page
    only. When old was itself replayed, its own list says where an item stood that
    morning, so a second replay still counts from the issue the reader first saw."""
    a, b = placements(old), placements(new)
    morning = {(m[1], m[2]): m[3] for m in (old.get('replayed') or {}).get('moved', []) if len(m) == 5}
    out = []
    for k in sorted(set(a) | set(b)):
        before = morning.get(k, ' and '.join(sorted(a.get(k, ('', set()))[1])) or 'not shown')
        after = ' and '.join(sorted(b.get(k, ('', set()))[1])) or 'not shown'
        if before != after:
            out.append(((b.get(k) or a.get(k))[0], k[0], k[1], before, after))
    return out


def card_key(c):
    # a post an AI grouping matched is never offered to the summary, so it never makes
    # the summary stale (the posts trial, 2026-11-17)
    return json.dumps(sorted([r['source'], r['link']] for r in c['items']
                             + [p for p in c.get('social') or [] if not p.get('ai_match')]))


def replay_summaries(data, old, models, log=print):
    """A replayed issue's card summaries: a card with the same headlines and posts as one
    of the day's cards keeps that card's summary; the others are drafted now, or go
    without when model calls are off. A summary that failed on the day (None) is tried
    again when model calls are on, and so is a morning summary an afternoon update kept
    after its redraft failed ('before', summary_fallback). Returns (kept, drafted)."""
    was = {card_key(c): c['summary'] for ln in old['lanes'] for c in ln['cards'] if 'summary' in c}
    todo, kept = [], 0
    for ln in data['lanes']:
        for c in ln['cards']:
            k = card_key(c)
            if k in was and (not models or (was[k] is not None and not was[k].get('before'))):
                c['summary'] = was[k]
                kept += 1
            else:
                todo.append(c)
    if not (todo and models):
        return kept, 0
    draft, why = summary.make_drafter()
    if not draft:
        log('no AI summary for the %d changed card(s): %s' % (len(todo), why))
        return kept, 0
    with metered('summary', data['date'], draft):
        summary.add_to_issue(data, draft, log, todo=todo)
    return kept, len(todo)


def replay_brief(data, old, models, issues, log=print):
    """A replayed issue's week in brief: kept when it was drafted from the same stories
    and items, drafted again when not (or dropped with model calls off). A brief saved
    before briefs recorded their basis is kept when model calls are off. issues holds
    every issue the weekly page would read, replayed ones as replayed. Returns what
    happened: 'kept', 'drafted', 'dropped' or 'none'."""
    if 'week_brief' not in old and not models:
        return 'none'
    week = issue.build_weekly({k: v for k, v in issues.items() if k <= data['date']}, data['date'])
    basis = summary.brief_basis(week)
    ob = old.get('week_brief')
    if ob and ob.get('before') and not models:
        # the morning brief an afternoon update kept after its redraft failed (update_brief)
        data['week_brief'] = ob
        return 'kept'
    if 'week_brief' in old and (ob.get('basis', basis if not models else None) == basis if ob else not basis):
        data['week_brief'] = ob
        return 'kept'
    draft = summary.make_drafter()[0] if models else None
    if not draft:
        data.pop('week_brief', None)
        return 'dropped'
    with metered('week_brief', data['date'], draft):
        data['week_brief'] = summary.week_brief(week, draft, log)
    return 'drafted'


def replay(start, keys, profile, models=True, log=print, regroup_ai=False):
    """Remake the saved issues from their saved inputs with the current rules: for a rule
    fix to reach the issues already made, instead of fixing them by hand (the analyst,
    2026-11-01: "we need a better solution than me manually fixing these right?").

    Runs from start (default the first issue with inputs) through the newest issue,
    oldest first, each day starting from the story state the replayed day before it
    left, so a lane a fix changes on Monday carries into Tuesday. It refuses when a day
    in that span saved no inputs, because the chain cannot pass through it. Before
    writing anything it copies the issues, stories.json, names.json and seen.json to a
    new state/backups/replay-<time>/ folder. The names register is carried day to day
    like the story state, and names.json is saved from the last day. It fetches no feed, leaves seen-state and the
    run log alone (the replay is logged under 'replays'), keeps every AI summary, group,
    second-read verdict and week in brief whose input is unchanged, and makes model
    calls only for what changed, none when models is False. Each issue is stamped
    'replayed' with the time, the code's commit and what was kept or redone.

    regroup_ai (--regroup) calls the AI grouping again on the start day only, even where
    it offers the same items, for a grouping rule fix to reach a day already made (Nov 23,
    GL.iNet); a day with an afternoon update is not regrouped. The day is stamped
    'regrouped' only when that call's groups were used, and the replays log entry names
    the day ('regroup'). Changed cards can also redraft that day's card summaries and the
    week in brief, as any changed card does."""
    days = saved_issue_days()
    olds = {day: load_issue(day) for day in days}
    have = [day for day in days if (olds[day].get('inputs') or {}).get('version') == INPUTS_VERSION]
    if not have:
        log('no saved issue has its inputs, so there is nothing to replay: issues save them since 2026-11-02')
        return 1
    start = start or have[0]
    todo = [day for day in days if day >= start]
    gap = [day for day in todo if day not in have]
    if not todo or start not in days:
        log('no saved issue for %s; the issues with inputs run from %s to %s' % (start, have[0], have[-1]))
        return 1
    if gap:
        log('cannot replay from %s: %s saved no inputs, so the story state cannot be carried through %s. '
            'Replay from a day after it.' % (start, ', '.join(gap), 'it' if len(gap) == 1 else 'them'))
        return 1
    at = utcnow()
    dest = os.path.join(os.path.dirname(STATE), 'backups', 'replay-%s' % at.strftime('%Y-%m-%d-%H%M%S'))
    if os.path.exists(dest):
        log('backup folder %s already exists; nothing replayed' % dest)
        return 1
    err = backup_state(dest)
    if err:
        log('backup to %s failed (%s); nothing replayed' % (dest, err))
        return 1
    # state/ is not in git, and the daily self-backup will soon hold the remade issues,
    # so the morning's originals also go to the self-backup folder, under backups/
    ext = os.environ.get(BACKUP_ENV)
    if ext:
        try:
            shutil.copytree(dest, os.path.join(ext, 'backups', os.path.basename(dest)))
            log('backup copied to %s' % os.path.join(ext, 'backups', os.path.basename(dest)))
        except OSError as e:
            log('copying the backup to %s failed (%s: %s); it is still in %s' % (ext, type(e).__name__, e, dest))
    commit = code_version()
    try:
        backup_name = os.path.relpath(dest, ROOT).replace(os.sep, '/')
    except ValueError:  # another drive
        backup_name = dest
    os.makedirs(OUTDIR, exist_ok=True)
    # every day is built in memory first and written only when all are made, so a
    # failure while building leaves the saved issues as they were
    paged = {day: olds[day] for day in days if os.path.exists(os.path.join(OUTDIR, '%s.html' % day))}
    prior = olds[todo[0]]['inputs']['prior']
    # the names register is carried day to day like the story state: the start day's
    # saved one, or, for an issue saved before the register, one rebuilt from its prior
    names = olds[todo[0]]['inputs'].get('names')
    report, made = [], []
    for day in todo:
        old = olds[day]
        inputs = dict(old['inputs'], prior=prior, names=starting_register(names, prior, keys))
        # the day's saved KEV records cover the CVEs its own run knew of; a fix that gives
        # an earlier day's story a new CVE can bring one this day has no record for
        unknown = sorted(prior_cves(prior) - prior_cves(old['inputs']['prior']) - set(inputs['catalog'])
                         - {c for i in inputs['items'] + inputs['kev_items'] for c in cves_in(i)}
                         - {i['kev']['cve'].upper() for i in inputs['kev_items'] if i.get('kev')}
                         - {r['cve'] for r in (inputs.get('article_ids') or {}).values() if r.get('cve')})
        if unknown:
            log('%s: %d CVE id(s) reach this day only through the replayed story state, and the day saved no '
                'KEV record for them, so a KEV listing older than the window would not show: %s' % (
                    day, len(unknown), ', '.join(unknown)))
        # a day that had an afternoon update is rebuilt once, as the update rebuilt it
        # (plan 1.6): its saved verdicts and AI cards stand, and its marks are carried
        two_run = any(r.get('kind') == 'update' for r in old['inputs'].get('runs') or [])
        ctx = {'at': None, 'first': (old.get('editions') or [{}])[0].get('at') or old['inputs']['now']} \
            if two_run else None
        # --regroup applies to the day named only: the days after it keep their saved groups
        # unless their offer changed, so one rule fix does not re-roll a week (code review)
        data, saved, parts = build_issue(inputs, keys, profile, last_issue_before(day), models=models, old=old,
                                         log=log, update=ctx, regroup_ai=regroup_ai and day == todo[0])
        kept, drafted = replay_summaries(data, old, models, log)
        paged[day] = data
        brief = replay_brief(data, old, models, paged, log)
        if two_run:
            stamp_marks(data, old)
        moved = moves(old, data)
        was_read = {(v['source'], v['link']) for v in (old.get('lane_check') or {}).get('items', [])}
        data['replayed'] = {
            'at': at.isoformat(), 'commit': commit, 'from': todo[0], 'backup': backup_name,
            # the folder holding the issue as the reader first saw it, kept across replays
            'morning_backup': (old.get('replayed') or {}).get('morning_backup') or backup_name,
            'moved': [list(m) for m in moved], 'summaries_kept': kept, 'summaries_drafted': drafted,
            'week_brief': brief,
            'second_read_kept': sum(1 for v in (data.get('lane_check') or {}).get('items', [])
                                    if (v['source'], v['link']) in was_read)}
        if regroup_ai and day == todo[0] and parts.get('regrouped'):
            data['replayed']['regrouped'] = True
        if two_run and old.get('editions'):
            # its moves count from the issue as last published: the latest edition (G5)
            data['replayed']['against'] = old['editions'][-1]['at']
        made.append((data, saved))
        report.append((day, moved))
        prior = json.loads(json.dumps(saved))  # as the next day's run would read it from stories.json
        names = parts['names']
    # before the writes, so the calls are on record even if writing fails
    usage_err = save_usage('replay', at)
    hold_lock()  # a replay that lost its lock to a takeover writes nothing (LostLock)
    RUN_CTL['backup'] = dest  # each day's commit names the backup in its journal
    try:
        for data, saved in made:
            write_issue(data, saved)
        hold_lock()
        save_stories(prior)
        save_names(names)
    except Exception:
        log('replay stopped while writing; some issues may be remade and others not, and stories.json and '
            'names.json may be the old ones. The originals are in %s: copy its issues folder, stories.json, '
            'names.json and seen.json back into state (when it holds no names.json, delete state/names.json '
            'instead), then run --rerender.' % dest)
        raise
    finally:
        RUN_CTL['backup'] = None
    hold_lock()
    state = load_state()
    state.setdefault('replays', []).append({
        'at': at.isoformat(), 'from': todo[0], 'to': todo[-1], 'commit': commit, 'models': models,
        'backup': backup_name, 'moved': {day: len(m) for day, m in report}})
    if regroup_ai:
        state['replays'][-1]['regroup'] = todo[0]
    if usage_err:
        state['replays'][-1]['usage_error'] = usage_err
        log('saving the replay\'s model spend to %s failed: %s' % (usage_path(), usage_err))
    state['replays'] = state['replays'][-50:]
    save_state(state)
    log('replayed %d issue(s), %s to %s, with the rules at commit %s; originals in %s' % (
        len(todo), todo[0], todo[-1], commit or 'unknown', dest))
    for day, moved in report:
        log('%s: %s from the morning\'s issue' % (
            day, '%d item(s) placed differently' % len(moved) if moved else 'no item placed differently'))
        for title, source, _, before, after in moved:
            log('  %s, %s: %s to %s' % (summary.shown(source, 80), summary.shown(title), before, after))
    return 0


def research_layer(stories=None, log=print, data=None, notes=None):
    """The private research layer, or None when DIGEST_ANALYSIS_DIR names no research
    folder. A failure in it is logged and costs nothing: the pages render without it.
    data, an issue not yet saved, stands in for its date's saved issue, as it will read
    back from disk, so the masthead's desk count and the desk see it (render_pages).
    notes, a saving run's log entry, gets the failure as 'layer_error', since the
    scheduled run (pythonw) prints nowhere."""
    try:
        return research.load_layer(OUTDIR, issues_dir(), load_stories() if stories is None else stories,
                                   os.path.join(HERE, 'feeds.json'), log=log, issue=data)
    except Exception as e:
        log('research layer: off for this run, %s: %s' % (type(e).__name__, e))
        if notes is not None:
            notes['layer_error'] = '%s: %s' % (type(e).__name__, e)
        return None


# Set by the public showcase render for the pages it builds from a copy of the saved
# issues with --rerender: issue.PUBLIC folds each card's sorting notes behind a 'How this
# was sorted' toggle. Any value but empty or 0 means public, so a 'true' or 'yes' never
# slips past the locks; main() refuses every mode but --rerender while it is set, so a
# scheduled run that inherits it stops before fetching.
PUBLIC_ENV = 'DIGEST_PUBLIC'


def public_env(env=None):
    return ((os.environ if env is None else env).get(PUBLIC_ENV) or '').strip() not in ('', '0')


def in_checkout(root=None):
    """True when this tree sits in a git checkout: .git (a folder in a main checkout, a
    file in a worktree) in the tree itself, as in the public repo where scripts/ sits at
    the root, or in the folder above it, as in the source repo. The public render's copied
    tree, made with git archive, has neither."""
    root = ROOT if root is None else root
    return any(os.path.exists(os.path.join(d, '.git')) for d in (root, os.path.dirname(root)))


def render_pages(data, stories=None, log=print, notes=None):
    """(pages, removals, layer): the text of every page an issue rewrites, by path, and
    nothing written. The pages are its page and Left out page, every daily page of its
    week, the week pages, weekly.html, the list of issues and the published report pages;
    removals are the report pages no longer published; layer is the private research
    layer the pages were rendered with, or None, for write_desk.

    With the research layer on, the pages also carry the LOCAL ONLY desk link in the
    masthead, and the newest issue's run writes the desk and the report pages into the
    analysis folder (write_desk, after the commit). Reports published to the cve-reports
    repo on GitHub show on every page, layer or not (published.py), each with its own
    report page in reports/, rendered first so that only the pages that render are
    linked (reportpages.py). Everything is rendered before the first file is replaced,
    since 2026-11-18, so the commit can write the pages as one with the issue. notes is
    the run's log entry, for a failure in the research layer (research_layer)."""
    public = public_env()
    if public:
        # the public showcase render never reads the private research folder or carries
        # its layer, and reads its reports from a named clone of the public cve-reports
        # repo: stop before anything is read or rendered (spec R2, R3), on the setting
        # itself, not on whether the layer would have loaded
        if in_checkout():
            # the public render works on a copied tree (spec R1); inside a git checkout
            # it would rewrite that checkout's own pages
            raise RuntimeError('%s is set but %s is inside a git checkout; a public render runs only in a '
                               'copied tree' % (PUBLIC_ENV, ROOT))
        if (os.environ.get(research.ENV) or '').strip() or research.analysis_dir():
            raise RuntimeError('%s is set, and so is the private research folder (%s); unset it for a public '
                               'render' % (PUBLIC_ENV, research.ENV))
        if not (os.environ.get(published.ENV) or '').strip():
            raise RuntimeError('%s is set but %s is not; a public render reads its reports from a named clone '
                               'of the public cve-reports repo' % (PUBLIC_ENV, published.ENV))
    layer = None if public else research_layer(stories, log, data, notes)
    issue.LOCAL = desk.Overlay(layer, OUTDIR, log) if layer else None
    repo = published.repo_dir(analysis=None if public else research.analysis_dir())
    if public and not published.is_public_clone(repo):
        # a typo would ship pages with no reports, and a private or staging clone would
        # ship reports not yet published (spec C3, C4)
        raise RuntimeError('%s is set but %s (%s) is not a clone of %s' % (
            PUBLIC_ENV, published.ENV, os.environ.get(published.ENV), published.REPO_URL))
    issue.PUBLISHED = published.load(repo, log)
    pages, removals = {}, []
    try:
        issue.PUBLIC = public
        days, saved = load_issues(data)
        try:
            issue.PUBLISHED, reports, removals = reportpages.write(
                OUTDIR, issue.PUBLISHED, lambda path: published.report_text(repo, path), saved, log, pages_only=True)
            pages.update(reports)
        except Exception as err:
            log('report pages: not written, %s: %s' % (type(err).__name__, err))
            issue.PUBLISHED = {}
        have = set(saved)
        named = {issue.left_out_name(data['date']): issue.render_left_out(data)}
        # every daily page of the week, so each one's date boxes link the days added since,
        # and of last week, whose next-week arrow appears with this week's first issue (the
        # export UI review, 2026-12-01: before, a past week's dailies kept a dead arrow)
        last_week = (datetime.strptime(issue.week_start(data['date']), '%Y-%m-%d') - timedelta(days=7))
        for day in issue.week_dates(last_week.strftime('%Y-%m-%d')) + issue.week_dates(data['date']):
            if day in saved:
                named['%s.html' % day] = issue.render_daily(
                    saved[day], weekly_href=issue.week_page(day), days=issue.week_nav(day, have, current=day))
        # this week's page, and last week's, whose next-week link appears with this week's
        # first issue; weekly.html is the newest week's
        for day in (last_week.strftime('%Y-%m-%d'), data['date']):
            if any(d in saved for d in issue.week_dates(day)):
                named[issue.week_page(day)] = issue.render_weekly(issue.build_weekly(saved, day))
        if issue.week_start(data['date']) == issue.week_start(days[0]):
            named['weekly.html'] = named[issue.week_page(data['date'])]
        named['index.html'] = issue.render_index([(day, saved[day]['counts']['stories']) for day in days
                                                  if day in saved])
        pages.update((os.path.join(OUTDIR, name), text) for name, text in named.items())
    finally:
        issue.LOCAL = None
        issue.PUBLISHED = {}
        issue.PUBLIC = False
    return pages, removals, layer


def write_desk(layer, data, log=print):
    """The desk and its report pages, for the newest issue's run with the layer on;
    written after the commit, as before. A failure is logged and costs nothing."""
    if layer and (not layer.days or data['date'] >= layer.days[0]):
        try:
            log('desk: %s' % desk.write(layer))
        except Exception as e:
            log('desk: not written, %s: %s' % (type(e).__name__, e))


def write_pages(data, stories=None, log=print):
    """An issue's page and Left out page, and the weekly issue and list of issues as of
    its date, rendered (render_pages) and then written as one commit; then the desk."""
    pages, removals, layer = render_pages(data, stories, log)
    commit([(path, text, '') for path, text in pages.items()], removals)
    write_desk(layer, data, log)


def show_queue(cve=None, urls=False, out=print):
    """--update-queue, or --leads CVE: read from the saved stories and issues and the
    analysis folder; nothing is fetched and nothing runs."""
    layer = research_layer(log=lambda m: print(m, file=sys.stderr))
    if not layer:
        print('the research layer is off: set %s to the folder that holds cve-assisted-research' % research.ENV,
              file=sys.stderr)
        return 2
    if not cve:
        q = layer.queue()
        if not q:
            out('No research is behind the coverage: no story with research on file has items dated after its capture.')
        for entry in q:
            out('%s, captured %s' % (entry['title'], entry['captured']))
            for c in entry['cves']:
                out('  %s  %s  research captured %s' % (c['cve'], c['research']['product'], c['research']['captured']))
            for r in entry['reasons']:
                out('  - %s' % r)
        return 0
    cve = cve.strip().upper()
    found = layer.leads(cve)
    if not found:
        print('%s has no research on file in %s' % (cve, layer.adir), file=sys.stderr)
        return 1
    r, sids, items, posts = found
    team = [i for i in items if i['kind'] == 'research']
    if urls:
        for i in team:
            out(i['link'])
        return 0
    out('%s %s: research captured %s, %s.' % (cve, r['product'], r['captured'],
                                              ('%d Bugatu item(s) since' % len(items)) if sids else 'no Bugatu story'))
    out('Leads, never sources: research captures each page live and labels it.')
    out('Research-team pages (candidates; pipe them with --urls into update_plan.py --known):')
    for i in team:
        out('  %s  %s%s  %s' % (i['day'], i['source'], ', already cited' if i['cited'] else '', i['link']))
    if not team:
        out('  none')
    out('News and agency items (leads: trace the party that did the work):')
    rest = [i for i in items if i['kind'] != 'research']
    for i in rest:
        out('  %s  %s%s  %s  %s' % (i['day'], i['source'] or 'unknown outlet', ', already cited' if i['cited'] else '',
                                   i['title'], i['link']))
    if not rest:
        out('  none')
    out('Social posts:')
    for p in posts:
        out('  %s  %s  %s' % ((p.get('published') or '')[:10], p.get('source', ''), p.get('link', '')))
    if not posts:
        out('  none')
    return 0


if __name__ == '__main__':
    sys.exit(main())
