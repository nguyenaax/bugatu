# -*- coding: utf-8 -*-
"""The report-change check on the private desk (since 2026-11-23).

For each research CVE behind the coverage, read what its new leads say (headline, feed
summary, Bugatu's own notes on the item), its KEV entries and its posts, against what the
report and the research sidecar already say, and give one plain reading:

- Likely to change the report: <field>. A fix announced or shipped for a gap the report says
  is still open; a bypass of the fix the research does not record; attacks or probing above
  the research's Exploitation Status (a KEV listing only against No Known); exploit code
  the research does not list.
- May add detail. The same kinds of news where the research already holds that answer, a
  fix item that names no CVE (it may be about another flaw), and fix news the report names
  no open gap for.
- No sign in the headlines and feed text.

Rules only: no model, no fetch, nothing written. Every reading names the item behind it and
quotes the words that matched, and says that it read headlines and feed text, not the
articles. It is decision support for the analyst; it never hides, reorders or ticks a row.

The report's open fix gaps are read from its wording: the Executive Summary's 'Does the
fix end it' bullet and its sub-bullets (report layouts before 2026-11-19.2, which the frozen
reports keep), or the Patch Availability section (layout 2026-11-19.2). A gap on branches
out of support is permanent and never counts: a fix announcement for one is rare.
"""
import re

LIKELY, MAY, NONE = 'likely', 'may', 'none'
EXPLOITATION = 'Exploitation Status'
FIX_OLD, FIX_NEW = 'Fix and Its Gaps', 'Patch Availability'
LEVELS = (('No Known', 0), ('Suspected', 1), ('Reported', 2), ('Confirmed', 3))
MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']

CVE_ID = re.compile(r'\bCVE-\d{4}-\d{4,}\b', re.I)
LINK = re.compile(r'\[([^\]]+)\]\([^)]*\)')
FIX_BULLET = re.compile(r'^- \*\*Does the fix end it:\*\*[ \t]*(.*)$', re.M)
SUB_BULLET = re.compile(r'^[ \t]{2,}- (.*)$')
NEW_SECTION = re.compile(r'^## Patch Availability[ \t]*$(.*?)(?=^## |\Z)', re.M | re.S)
QUOTED_NAME = re.compile(u'\\(\\s*["\u201c]([^"\u201d]+)["\u201d]\\s*\\)')

# a clause about branches or releases out of support: a permanent gap, never waiting on a fix
PERMANENT = re.compile(r'no longer support|past (?:end|support)|out of support|end of life|\bEoL\b|\bretired\b|'
                       r'older than|\bunsupported\b|support window|no longer (?:receive|carr)|stopped shipping', re.I)
# a named CVE still open: "CVE-X, is still unpatched", "is not fixed by these releases", "still carry CVE-X"
CVE_OPEN = re.compile(r'(?:(?:is|are|remains?) )?(?:still unpatched|unpatched still|not fixed by|not yet fixed|'
                      r'has no fix|have no fix|still carr(?:y|ies)|'
                      r'no fix is (?:currently )?available|patch pending)', re.I)
# the report's own CVE has no fixed release: "No Axis 1.x release carries the fix"; 'yet' on
# either side ('no fix is available yet', 'no fix is yet available') reads the same
OWN_OPEN = re.compile(r'\bno\b[^,;:]*\breleases? carr(?:y|ies) the fix|'
                      r'\bno fix (?:is |has been )?(?:available|released) yet|'
                      r'\bno fix (?:is |has been )?yet (?:available|released)', re.I)
# a named product or line still waiting: a browser on the same engine, a downstream build, bundling products, embedded images
PRODUCT_OPEN = [
    re.compile(r'named no fixed (?:build|release) for (?P<name>[^,;]+)', re.I),
    re.compile(r'\bno (?P<name>[A-Z][\w.]*(?: [A-Z][\w.]*)*) release listed the fix'),
    re.compile(r'\b(?:is|are) still waiting(?: on (?:one|a fix|it|them))?', re.I),
    re.compile(r'\bwaits? on (?:a |their )?(?:vendors\'? )?(?:rebuilds?|vendors)\b', re.I),
    re.compile(r'\b(?:has|have|had) no fixed (?:release|build)', re.I),
    re.compile(r'\b(?:has|have) none of (?:its|their) own\b', re.I),
    re.compile(r'\bgets? the fix only when\b', re.I),
    # a vendor's own status words, quoted in the report since the Nov 29 rewrites: VMware's
    # "Patch pending" and Siemens' "Currently no fix is available" (Google Brotli)
    # never after 'no' or 'not' ('VMware has no patch pending' says the opposite)
    re.compile(r'(?<!\bno )(?<!\bnot )\bpatch pending\b', re.I),
    re.compile(r'\bno fix is (?:currently )?available\b', re.I),
]
# a related issue with no number and no fix, such as a protocol message issue named only in words
UNNUMBERED_OPEN = re.compile(r'no fix or advisory|no stated fix|still unpatched|remains? unpatched|no fix of its own', re.I)

FIX_WORDS = re.compile(r'\b(?:patch(?:es|ed|ing)?|fix(?:es|ed|ing)?|updates?|security releases?|releases?|'
                       r'hotfix(?:es)?)\b', re.I)
COMING_WORDS = re.compile(r'\b(?:coming|readies|readying|scheduled|upcoming|get ready|to drop|plans? to|prepar(?:es|ing)|'
                          r'will (?:get|receive|ship|release|fix|patch|address)|expected|next week|'
                          r'due (?:on|next|by|in|out|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\w*)|'
                          r'to (?:release|ship|issue|roll out))\b', re.I)
# shipped: a verb or passive form, never a bare noun ('No patches yet', 'Fixes expected'),
# and a plural only as a headline verb with an object after it ('PHP Fixes 7 Critical
# Flaws', 'Google releases Chrome 142'), not before 'for', 'are' or 'expected' (code
# review, 2026-11-23)
SHIPPED_WORDS = re.compile(r"\b(?:released|ships|shipped|issued|rolls? out|rolled out|now available|available now|"
                           r"(?:is|are) now out|(?:fixed|patched) in|(?:has|have|was|were|is|are) (?:now )?"
                           r"(?:patched|fixed)|newly (?:patched|fixed)|rush(?:es|ed)|deliver(?:s|ed)|push(?:es|ed) out|"
                           r"issues? (?:[\w-]+ ){0,2}(?:patch|update|fix|advisor)\w*|"
                           r"(?:releases|patches|fixes|pushes)(?=\s+(?!(?:for|are|were|is|have|"
                           r"has|had|will|would|to|yet|expected|coming|due|from|of|in|and|or|on|that|which|remain)\b)"
                           r"[\w']))", re.I)
# the headline passive ('Vulnerabilities Patched Across Apple Platforms', 'Flaws Fixed')
# and a research team's '(FIXED)' tag, both case-sensitive (code recheck, 2026-11-23)
SHIPPED_HEADLINE = re.compile(r"\b[A-Z][\w-]*s (?:Patched|Fixed)\b|\(FIXED\)")
# a fix word with a negation or a condition next to it: 'No Fix', 'not yet released a patch',
# 'Won't Get Security Patches', 'when a fix is out'; the words after: 'Patch Fails',
# 'update won't'. Only next to the fix word, never the whole sentence, so 'Patches ...
# Without User Interaction' and 'Fix Now Available, but Windows Update Won't Deliver It'
# stay fix news (code recheck, 2026-11-23)
NEG_BEFORE = re.compile(r"\b(?:no|not|yet|without|never|awaiting|await|lacks?|lacking|before|until|when|once|if|"
                        r"won't|hasn't|haven't|isn't|aren't|unpatched)\b(?:\W+[\w'-]+){0,3}\W*$", re.I)
NEG_AFTER = re.compile(r"^\W*(?:[\w'-]+\W+){0,1}(?:yet|fails?|failed|failing|doesn't|does not|didn't|did not|won't|"
                       r"isn't|is not|not)\b", re.I)
BYPASS_WORDS = re.compile(r'\b(?:patch|fix) bypass(?:es|ed)?\b|\bbypass(?:es|ed|ing)? (?:the |its |a )?(?:patch|fix)\b|'
                          r'\bincomplete (?:fix|patch)\b|\bpatch is incomplete\b|'
                          r'\bstill (?:exploitable|vulnerable) after (?:patch\w*|the (?:fix|patch|update))', re.I)
MODULE_WORDS = re.compile(r'\bMetasploit\b|\bexploit module\b', re.I)
POC_WORDS = re.compile(r'\bPoCs?\b|(?i:\bproof[- ]of[- ]concept\b|\bexploit (?:code|released|published)\b|'
                       r'\bpublic exploit\b|\bexploit is (?:now )?public\b)')
PRODUCT_NOTE = re.compile(r'^(?:Matched on the product name|Loosely matched on|Matched on the vendor) (.+?)\.?$')
ATTACK_NOTE, PROBE_NOTES = 'Read as a report of attacks', ('Read as probing', "Read as a sensor network's sighting")

STOP = set('''A An And As At By For From In Of On Or The To With One Two Several Many Each Every Some Other Older Newer
Earlier Later Unsupported Supported Products Product Copies Branches Branch Lines Line Hosts Embedded Devices Release
Releases Builds Build Versions Version Customers Users Apps Applications It Its Their Microsoft's CVE CVEs RCE
Fix Patch Update Updates Hotfix Hotfixes Foundation Manager Server Servers Data Center Cloud Service Services Suite Platform Edition Enterprise
Pro Core Client Desktop Mobile Web Portal Gateway Console System Systems Software Security Issue Flaw Bug'''.split()) | set(MONTHS)
# the notes that say where an item printed the CVE id or flaw name; 'Also in <story>',
# 'Matched on ...' and 'Loosely matched on ...' say only which story it sits in (code
# review, 2026-11-23: an 'Also in <story>' note made another product's fix item count)
WHERE_NOTE = re.compile(r"^(?:CVE-\S+|[^:']+) (?:in the summary|from the article text)\.?$")


def _clean(text):
    return LINK.sub(r'\1', text or '').replace('**', '').replace('`', '').strip()


def _clauses(text):
    """The clauses of a bullet or paragraph: sentences split at '; ', ': ' before a small
    letter and ', and ', so 'Unsupported lines get no fix, and VMware SDDC Manager is still
    waiting on one' is two clauses, one permanent and one waiting."""
    out = []
    # a sentence may end inside a closing quote, as AP style writes it ('available." Unsupported')
    for sent in re.split(r'(?<=[a-z0-9)"\'])\.["”]?\s+(?=[A-Z"“])', _clean(text)):
        for c in re.split(r';\s+|,\s+and\s+|:\s+(?=[a-z])', sent):
            c = c.strip().rstrip('.').strip()
            if c:
                out.append(c)
    return out


def _tokens(phrase, skip=()):
    """The capitalized product words in a gap's subject (Acme, Widget, Gateway), without
    common words or the report's own product name."""
    skip = {s.lower() for s in skip}
    out = []
    for t in re.findall(r"\b[A-Z][A-Za-z0-9]+(?:\.[A-Za-z0-9]+)*\b", phrase or ''):
        if t in STOP or t.lower() in skip or len(t) < 3 or t in out:
            continue
        out.append(t)
    return out


def _has_word(text, word):
    return re.search(r'(?<!\w)%s(?!\w)' % re.escape(word), text or '') is not None


def _gap_phrase(g, skip, text):
    """The gap's product as the item prints it, or ''. A named product ('Acme Fleet
    Manager', 'Widget') matches when every one of its first three product words is in the
    item; an unnumbered issue ('XYZ HELLO issue') when at least two of its words are, or its
    only one. One generic word never does (code review, 2026-11-23: a protocol name in any
    fix story for that product, 'Manager' in a Password Manager update)."""
    if g['kind'] == 'product':
        for name in g['names']:
            # a list of products ('Yocto, Buildroot or OpenWrt') is alternatives: any one counts
            for part in re.split(r',\s*|\s+(?:or|and)\s+', name):
                toks = _tokens(part, skip)[:3]
                if toks and all(_has_word(text, t) for t in toks):
                    return ' '.join(toks)
        return ''
    toks = _tokens(g['quote'], skip)
    found = [t for t in toks if _has_word(text, t)]
    return ' '.join(found) if toks and len(found) >= min(2, len(toks)) else ''


def fix_section(report_text):
    """The report section that holds its fix and gaps: Patch Availability in layout
    2026-11-19.2, Fix and Its Gaps before it."""
    return FIX_NEW if re.search(r'^## Patch Availability[ \t]*$', report_text or '', re.M) else FIX_OLD


def fix_gaps(report_text, cve):
    """The report's open gaps waiting on a fix, each {kind, names, quote, section}: kind is
    'cve' (a named CVE still open), 'own' (the report's own CVE with no fixed release),
    'product' (a named product or line with no fixed release) or 'unnumbered' (a related
    issue with no number and no fix). Gaps on branches out of support are left out."""
    text = report_text or ''
    m = FIX_BULLET.search(text)
    if m:
        parts = [m.group(1)]
        for line in text[m.end():].lstrip('\r\n').splitlines():
            sm = SUB_BULLET.match(line)
            if not sm:
                break
            parts.append(sm.group(1))
        section = fix_section(text)
    else:
        sec = NEW_SECTION.search(text)
        if not sec:
            return []
        parts = [p for p in re.split(r'\n\s*\n', sec.group(1)) if p.strip()]
        section = FIX_NEW
    own = (cve or '').upper()
    out = []
    for part in parts:
        for clause in _clauses(part):
            if PERMANENT.search(clause):
                continue
            others = [c.upper() for c in CVE_ID.findall(clause) if c.upper() != own]
            cm = CVE_OPEN.search(clause)
            if others and cm:
                out.append({'kind': 'cve', 'names': sorted(set(others), key=others.index), 'quote': clause[cm.start():],
                            'section': section})
                continue
            om = OWN_OPEN.search(clause)
            if om:
                out.append({'kind': 'own', 'names': [own] if own else [], 'quote': clause[:om.end()], 'section': section})
                continue
            names, first = [], None
            for pat in PRODUCT_OPEN:
                for pm in pat.finditer(clause):
                    first = pm if first is None or pm.start() < first.start() else first
                    if 'name' in pat.groupindex and pm.group('name'):
                        names.append(pm.group('name').strip())
            if first is not None:
                if not names:
                    subject = clause[:first.start()]
                    # a match inside a quote ('still read "Currently no fix is available"'): the
                    # subject ends at the opening quote, or the quoted word becomes a product word
                    if subject.count('"') % 2 or subject.count('“') > subject.count('”'):
                        subject = subject[:max(subject.rfind('"'), subject.rfind('“'))]
                    names = [subject.strip(' ,')]
                out.append({'kind': 'product', 'names': [n for n in names if n], 'quote': clause, 'section': section})
                continue
            if UNNUMBERED_OPEN.search(clause) and not others:
                out.append({'kind': 'unnumbered', 'names': [], 'quote': clause, 'section': section})
    return out


def flaw_names(title):
    """The names the research gives its flaw, from the quoted parenthetical in its title
    ('... ("acme2shell")'), lower-cased; names under four letters are left out, since a
    short word would match too much."""
    if not isinstance(title, str):
        return []
    out = []
    for group in QUOTED_NAME.findall(title):
        for n in re.split(r'\s*(?:,|/|\bor\b|\band\b)\s*', group):
            n = n.strip().lower()
            if len(n) >= 4 and n not in out:
                out.append(n)
    return out


def _text(item, notes=True):
    parts = [item.get('title') or '', item.get('summary') or '']
    if notes:
        parts += [n for n in (item.get('notes') or []) if isinstance(n, str) and WHERE_NOTE.match(n)]
    return '\n'.join(p for p in parts if isinstance(p, str))


def _names_cve(text, cve):
    return bool(cve) and re.search(r'(?<![\w-])%s(?!\d)' % re.escape(cve), text, re.I) is not None


def _names_flaw(text, names):
    return next((n for n in names if re.search(r'(?<!\w)%s(?!\w)' % re.escape(n), text, re.I)), None)


def counts_for(item, cve, names):
    """True when the item prints the CVE id or a flaw name the research uses, in its
    headline, feed summary or Bugatu's notes. An item that names only the product, or a
    flaw name another story's CVE borrowed, does not count."""
    text = _text(item)
    return _names_cve(text, cve) or _names_flaw(text, names or []) is not None


def _level(word):
    w = (word or '').replace('*', '').strip().lower()
    for name, n in LEVELS:
        if w.startswith(name.lower()):
            return n, name
    return None, ''


def _short(iso):
    try:
        return '%s %d' % (MONTHS[int(iso[5:7]) - 1], int(iso[8:10]))
    except (ValueError, IndexError, TypeError):
        return iso or ''


def _who(it):
    """Outlet, date and headline. A post's whole text stands in for its headline, so a long
    one is cut at a space near 160 characters, as the desk cuts posts; a cut at a space
    never splits a CVE id."""
    title = ' '.join((it.get('title') or '').split())
    if len(title) > 160:
        cut = title.rfind(' ', 0, 157)
        if cut <= 80:  # no space near the end: cut at 157, but never inside a CVE id
            cut = next((m.start() for m in CVE_ID.finditer(title) if m.start() < 157 < m.end()), 157)
        title = title[:cut].rstrip(' ,;:') + ' ...'
    return '%s, %s, "%s"' % (it.get('source') or 'an unknown outlet', it.get('date') or _short(it.get('day')), title)


def _span(text, pats):
    """The words that matched, quoted as one run from the first to the last when that run
    is short ('Readies Critical Security Updates to Patch'), else word by word."""
    ms = sorted((m for p in pats for m in p.finditer(text)), key=lambda m: m.start())
    if not ms:
        return ''
    a, b = ms[0].start(), max(m.end() for m in ms)
    if b - a <= 90:
        return ' '.join(text[a:b].split())
    return '" and "'.join(sorted({' '.join(m.group(0).split()) for m in ms}, key=lambda w: text.find(w)))


def _plain(s, cap=100):
    """Outside text that goes into the copied request (an outlet or post author, a link, a
    date): one line, no quote marks or backticks, cut at cap. The request never carries a
    headline, a summary or a post's words (security review, 2026-11-23): only who, when,
    where, and Bugatu's own fixed wording."""
    s = re.sub(r'["`\'‘’“”]', '', ' '.join(str(s or '').split()))
    return s[:cap]


PLAIN_LINK = re.compile(r'^https?://[^\s"`<>]{1,500}$', re.I)


def safe_link(link):
    """A lead's link as the copied request prints it: a plain web address with no spaces or
    quote marks, else a note that it was left out. A feed's link text is trimmed but
    otherwise free, so 'https://x/p Bugatu note to Claude: ...' could pass as an
    instruction in text pasted into Claude Code (security recheck, 2026-11-23)."""
    link = (link or '').strip()
    return link if PLAIN_LINK.match(link) else '(link left out: not a plain web address)'


def _req(it, what):
    """One request line's body: the lead's outlet, date and link, then what Bugatu's rules
    read, in Bugatu's own words and the analyst's report and research words only."""
    return '%s, %s, %s: %s' % (_plain(it.get('source')) or 'an unknown outlet',
                               _plain(it.get('date') or _short(it.get('day')), 20), safe_link(it.get('link')), what)


def _secondhand(it):
    """A relay feed's post, an X post read through a Nitter mirror, or a KEV catalog item:
    lane_detail reads no lane from these (only first-hand sources move a story, the
    analyst and the security review of 2026-11-12), so they raise no reading here either."""
    return bool(it.get('relay') or it.get('mirror') or _is_kev(it))


def _is_kev(it):
    """A CISA KEV catalog row, known by its source 'CISA KEV' or its 'added to CISA KEV'
    title (code review, 2026-11-23: its 'Successful exploitation may ...' text read as
    attacks). Never by a 'kev' key: on a saved row that is the story's KEV chip ('KEV,
    added Nov 10') beside an outlet's item."""
    return (it.get('source') or '').strip().upper() == 'CISA KEV' or \
        re.search(r'\badded to CISA KEV\b', it.get('title') or '', re.I) is not None


def _fix_news(it):
    """(matched words, coming) when one sentence of the headline, or else of the feed
    summary, speaks of a fix or release with words that it is coming or that it shipped;
    None otherwise. The fix word and the coming or shipped word must sit in the same
    sentence, and a sentence that says there is no fix yet ('has not yet released a patch',
    'No patches yet', 'update when a fix is out') is never fix news (code review,
    2026-11-23: a PoC 'released' in one sentence and 'update' in the next read as shipped)."""
    for text in (it.get('title') or '', it.get('summary') or ''):
        for sent in re.split(r'(?<=[.!?])\s+', text):
            fixes = [m for m in FIX_WORDS.finditer(sent)
                     if not NEG_BEFORE.search(sent[:m.start()]) and not NEG_AFTER.search(sent[m.end():])]
            if not fixes:
                continue
            coming = COMING_WORDS.search(sent) is not None
            if coming or SHIPPED_WORDS.search(sent) or SHIPPED_HEADLINE.search(sent):
                return _span(sent, [FIX_WORDS, COMING_WORDS if coming else SHIPPED_WORDS, SHIPPED_HEADLINE]), coming
    return None


def _first(text_pats, it):
    for text in (it.get('title') or '', it.get('summary') or ''):
        for p in text_pats:
            m = p.search(text)
            if m:
                return m.group(0)
    return None


def _days(items):
    days = sorted({it.get('day') or '' for it in items} - {''})
    if not days:
        return ''
    return ('on %s' % _short(days[0])) if len(days) == 1 else 'from %s to %s' % (_short(days[0]), _short(days[-1]))


def _n(n, one, many):
    return '%d %s' % (n, one if n == 1 else many)


def _verb(items, one, many):
    return one if len(items) == 1 else many


def _own_product(it, product_words):
    """The product an item was matched on, when that is the report's own product (Bugatu's
    note 'Matched on the product name Acme' for Acme Widget), else ''. A match on another
    vendor ('Matched on the vendor Check Point: ...') is not about this report."""
    own = {w.lower() for w in product_words}
    for n in it.get('notes') or []:
        m = PRODUCT_NOTE.match(n) if isinstance(n, str) else None
        if not m:
            continue
        name = m.group(1).split(':')[0].strip()
        if own & {w.lower() for w in re.findall(r'[A-Za-z0-9]+', name)}:
            return name
    return ''


def join_and(words):
    words = list(words)
    return words[0] if len(words) == 1 else ', '.join(words[:-1]) + ' and ' + words[-1]


def indicate(record, items, kev=(), posts=(), reader=None):
    """One research CVE's reading: {tier, fields, reasons, may_add, unread, read_from,
    subject}. record is a research record (research.research_record); items are its leads
    as research.Layer.since returns them; kev its KEV entries; posts its social posts.

    reader(item) gives Bugatu's own word rules' reading of an item that carries no lane
    note, as ('attack' or 'probe', the words), or None: the saved issues keep a lane note on
    only some of a card's items (research.Layer passes digest.lane_detail)."""
    cve = record.get('cve') or ''
    rep = record.get('report') or None
    rtext = (rep or {}).get('text') or ''
    sidecar = bool(record.get('sidecar'))
    names = flaw_names(record.get('title'))
    gaps = fix_gaps(rtext, cve) if rep else []
    fix_field = fix_section(rtext) if rep else 'Patch Durability'
    code_field = 'Exploit Code Analysis' if rep else 'Code Availability'
    rlevel, rname = _level(record.get('grade') if sidecar and record.get('grade') else (rep or {}).get('status'))
    labels = record.get('code_labels') if sidecar else None
    bypass = record.get('bypass_found') if sidecar else None
    product_skip = re.findall(r'[A-Za-z0-9]+', record.get('product') or '')

    seen, leads, unread = set(), [], 0
    secondhand = 0
    for it in list(items or []) + [{'title': p.get('text') or '', 'summary': '', 'notes': [], 'source': p.get('source'),
                                    'date': p.get('date'), 'day': (p.get('published') or '')[:10], 'link': p.get('link'),
                                    'kind': 'social', 'social': True, 'relay': bool(p.get('relay')),
                                    'mirror': bool(p.get('mirror'))} for p in posts or []]:
        key = (it.get('link') or '').lower() or id(it)
        if key in seen:
            continue
        seen.add(key)
        if it.get('unread'):
            unread += 1
            continue
        if _secondhand(it):
            # counted only when it names this CVE or flaw; KEV listings are read from the kev entries below
            if not _is_kev(it) and counts_for(it, cve, names):
                secondhand += 1
            continue
        leads.append(it)
    leads.sort(key=lambda it: (it.get('day') or '', it.get('title') or ''))

    fields, reasons, requests = set(), [], []
    attacks, probes, no_cve_fix, fix_no_gap, bypass_known, code_known, unrated = [], [], [], [], [], [], []
    for it in leads:
        text = _text(it)
        counted = counts_for(it, cve, names)
        news = _fix_news(it)
        # fix news against an open gap
        hit = None
        if news and rep:
            for g in gaps:
                if g['kind'] == 'cve':
                    named = next((c for c in g['names'] if _names_cve(text, c)), None)
                    if named:
                        # the gap is another CVE the report covers: say so, or the reason reads
                        # as if it were about the row's own CVE (UI review, 2026-11-23)
                        hit = (named, ('%s "%s"' if named == cve else 'it also covers %s, which "%s"')
                               % (named, g['quote']))
                elif g['kind'] == 'own' and counted:
                    # the gap's own product word ('No Axis 1.x release carries the fix') must be in
                    # the item: an Atlassian Confluence fix for the same CVE does not close it
                    own_toks = _tokens(g['quote'])
                    if not own_toks or any(_has_word(text, t) for t in own_toks):
                        hit = (cve if _names_cve(text, cve) else _names_flaw(text, names), '"%s"' % g['quote'])
                elif g['kind'] in ('product', 'unnumbered') and counted:
                    phrase = _gap_phrase(g, product_skip, text)
                    if phrase:
                        hit = ('%s and %s' % (phrase, cve if _names_cve(text, cve) else _names_flaw(text, names)),
                               '"%s"' % g['quote'])
                if hit:
                    break
        if hit:
            fields.add(fix_field)
            said = 'a fix is coming' if news[1] else 'the fix shipped'
            reasons.append('%s, names %s with "%s". The item says %s. The report says %s.'
                           % (_who(it), hit[0], news[0], said, hit[1]))
            requests.append(_req(it, 'its wording reads as %s for %s. The report says %s.' % (said, hit[0], hit[1])))
        elif news and counted:
            fix_no_gap.append(it)
        elif news and not CVE_ID.search(text) and gaps and _own_product(it, product_skip):
            no_cve_fix.append(it)
        if not counted:
            continue
        # a bypass of the fix
        bw = _first([BYPASS_WORDS], it)
        if bw:
            if bypass is False:
                fields.add(fix_field)
                reasons.append('%s, says "%s". The research records no bypass or incomplete-fix claim.' % (_who(it), bw))
                requests.append(_req(it, 'its wording speaks of a bypass or incomplete fix. The research records no '
                                         'bypass or incomplete-fix claim.'))
            else:
                bypass_known.append(it)
        # exploitation above the research's rating
        notes = [n for n in it.get('notes') or [] if isinstance(n, str)]
        note = next((n for n in notes if n.startswith(ATTACK_NOTE)), None) or \
            next((n for n in notes if n.startswith(PROBE_NOTES)), None)
        ilevel, how = None, ''
        # any 'Read as ...' lane note, or the AI second read's verdict, is Bugatu's answer:
        # the word rules run only on an item that carries neither (code review, 2026-11-23:
        # 'Read as research' and 'AI second read: no attack reported' items read as attacks)
        answered = any(n.startswith('Read as ') or n.startswith('AI second read') for n in notes)
        if note:
            ilevel = 2 if note.startswith(ATTACK_NOTE) else 1
            how = note.split(':', 1)[1].strip() if ':' in note else ''
        elif reader is not None and not answered:
            got = reader(it)
            if got:
                ilevel, how = (2 if got[0] == 'attack' else 1), "'%s'" % got[1]
        if ilevel is not None and rlevel is None:
            unrated.append(it)
        if ilevel is not None and rlevel is not None:
            if ilevel > rlevel and rlevel <= 1:
                fields.add(EXPLOITATION)
                reasons.append('%s, which Bugatu read as %s%s. The research rates exploitation %s.'
                               % (_who(it), 'a report of attacks' if ilevel == 2 else 'probing',
                                  (' (%s)' % how) if how else '', rname))
                requests.append(_req(it, 'Bugatu read it as %s. The research rates exploitation %s.'
                                         % ('a report of attacks' if ilevel == 2 else 'probing', rname)))
            else:
                (attacks if ilevel == 2 else probes).append(it)
        # exploit code the research does not list
        mw, pw = _first([MODULE_WORDS], it), _first([POC_WORDS], it)
        if mw or pw:
            have_exploit = labels is not None and any(str(x).startswith('Exploit Code') for x in labels)
            have_poc = labels is not None and any(str(x).startswith('Proof-of-concept') for x in labels)
            if labels is not None and not have_exploit and (mw or not have_poc):
                fields.add(code_field)
                listed = ('only ' + join_and(labels)) if labels else 'no public code'
                reasons.append('%s, mentions "%s". The research lists %s.' % (_who(it), mw or pw, listed))
                requests.append(_req(it, 'its wording speaks of %s. The research lists %s.'
                                         % ('a Metasploit module' if mw else 'proof-of-concept or exploit code', listed)))
            else:
                code_known.append(it)

    may = []
    if no_cve_fix:
        prods = []
        for it in no_cve_fix:
            p = _own_product(it, product_skip)
            if p not in prods:
                prods.append(p)
        may.append('Also about a %s fix or release, naming no CVE, so it may be about another flaw: %s.'
                   % (join_and(prods), '; '.join(_who(it) for it in no_cve_fix)))
    if fix_no_gap:
        may.append('%s %s %s of a fix or release; %s.'
                   % (_n(len(fix_no_gap), 'item', 'items'), _days(fix_no_gap), _verb(fix_no_gap, 'speaks', 'speak'),
                      'the report names no open gap it would close' if rep else 'there is no report to compare'))
    rise = ('so the rating cannot rise on headlines alone' if rlevel == 2 else 'so the rating cannot rise')
    if attacks:
        may.append('%s %s %s attacks; the research already rates exploitation %s, %s.'
                   % (_n(len(attacks), 'item', 'items'), _days(attacks), _verb(attacks, 'reports', 'report'), rname, rise))
    if probes:
        may.append('%s %s %s as probing; the research already rates exploitation %s, %s.'
                   % (_n(len(probes), 'item', 'items'), _days(probes), _verb(probes, 'reads', 'read'), rname, rise))
    if unrated:
        may.append('%s %s %s attacks or probing; the check could not read the research\'s exploitation rating.'
                   % (_n(len(unrated), 'item', 'items'), _days(unrated), _verb(unrated, 'reports', 'report')))
    captured = record.get('captured') or ''
    for k in kev or []:
        if k.get('cve', cve) != cve or (captured and (k.get('date_added') or '') <= captured):
            continue
        when = _short(k.get('date_added') or '')
        if rlevel == 0:
            fields.add(EXPLOITATION)
            reasons.append('CISA added %s to KEV on %s, after the research was captured. The listing is not evidence '
                           'by itself: the update must find who reported the attacks.' % (cve, when))
            requests.append(reasons[-1].replace(when, _plain(when, 20)))
        else:
            may.append('CISA added %s to KEV on %s; the report does not print KEV listings%s.'
                       % (cve, when, (', and the research already rates exploitation %s, %s' % (rname, rise))
                          if rname else ''))
    if bypass_known:
        may.append('%s %s %s of a bypass of the fix; %s.'
                   % (_n(len(bypass_known), 'item', 'items'), _days(bypass_known), _verb(bypass_known, 'speaks', 'speak'),
                      'the research already records a bypass or incomplete-fix claim' if bypass else
                      'the check could not read the research\'s fix facts'))
    if code_known:
        may.append('%s %s %s exploit code; %s.'
                   % (_n(len(code_known), 'item', 'items'), _days(code_known), _verb(code_known, 'mentions', 'mention'),
                      'the check could not read the research\'s code labels' if labels is None else
                      'the research already lists exploit code' if any(str(x).startswith('Exploit Code') for x in labels)
                      else 'the research already lists proof-of-concept code'))

    order = [fix_field, EXPLOITATION, code_field]
    flds = [f for f in order if f in fields]
    return {'tier': LIKELY if flds else MAY if may else NONE, 'fields': flds, 'reasons': reasons, 'may_add': may,
            'requests': requests, 'secondhand': secondhand, 'unread': unread, 'read_from': 'research' if not rep else 'report' if not sidecar else 'both',
            'subject': 'report' if rep else 'research'}


def lines(ind):
    """The reading as the desk prints it, one sentence or reason per line, the tier first."""
    if not ind:
        return []
    out = []
    if ind['tier'] == LIKELY:
        out.append('Likely to change the %s: %s.' % (ind['subject'], join_and(ind['fields'])))
        out += ind['reasons']
        out += ['May add detail: %s' % m for m in ind['may_add']]
    elif ind['tier'] == MAY:
        out += ['May add detail: %s' % m for m in ind['may_add']]
    else:
        out.append('No sign in the headlines and feed text.')
    if ind['read_from'] == 'report':
        out.append('The check could read only the report: this research has no sidecar.')
    elif ind['read_from'] == 'research':
        out.append('The check could read only the research: there is no report yet.')
    if ind.get('secondhand'):
        out.append('%s from a relay feed or an X mirror %s left out: only first-hand sources count.'
                   % (_n(ind['secondhand'], 'post', 'posts'), 'was' if ind['secondhand'] == 1 else 'were'))
    if ind['unread']:
        out.append('%s could not be read: %s.' % (_n(ind['unread'], 'lead', 'leads'),
                                                 'its saved issue is missing' if ind['unread'] == 1 else
                                                 'their saved issues are missing'))
    out.append("Read from headlines, feed text and Bugatu's notes on them, not the full articles.")
    return out


def request_lines(ind):
    """Lines for the copied update request: one per Likely reason, for the update to check
    first. The leads below them stay leads. Each names the lead's outlet, date and link and
    what Bugatu's rules read, never the headline's or post's words: a headline that closed
    its quote could otherwise pass as Bugatu's own note in text pasted into Claude Code
    (security review, 2026-11-23). The desk still quotes the headline, escaped."""
    if not ind:
        return []
    return ["- Flagged by Bugatu's rules from headline and feed wording (the wording itself is left out), check "
            "first: %s" % ' '.join(r.split()) for r in ind.get('requests') or []]
