# -*- coding: utf-8 -*-
"""Checks that feed and page markup is read in time that grows in step with its length,
and that the faster reading finds exactly what the old patterns found.

The security review of PR 115 (finding F1, 2026-11-23) measured the markup patterns in
clean, parse_lenient, nitter_quote and article_paras slowing with the square of the input:
160,000 characters of '<' in one feed description took 14.5 s, so one hostile feed or
article page could hold the whole scheduled run past its cut-off. Each timing check below
feeds one of those patterns the input that made it slow and asks for an answer in under
TIME_LIMIT seconds; on the old code each took several seconds or more.

The equality checks run the new functions and copies of the old patterns over random
markup-heavy strings, short enough for the old patterns to finish, and require the same
answer every time: same cleaned text, same feed items, same quoted post, same paragraphs.
No network and no saved state.

    python test_hostile_markup.py
"""
import html, os, random, re, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import digest as d  # noqa: E402

TIME_LIMIT = 1.0
failures = []


def check(name, ok, detail=''):
    print(('PASS  ' if ok else 'FAIL  ') + name + ('  [%s]' % (detail,) if detail and not ok else ''))
    if not ok:
        failures.append(name)


def timed(name, fn):
    started = time.perf_counter()
    try:
        fn()
    except ValueError as e:
        # parse_lenient's 'no items found' and parse_nitter's 'no posts' are answers too; any
        # other error is a failure, not a fast pass
        if 'no items found' not in str(e) and 'no posts in the feed' not in str(e):
            check('speed: %s raised no other error' % name, False, repr(e))
            return
    took = time.perf_counter() - started
    check('speed: %s, in under %.1f s' % (name, TIME_LIMIT), took < TIME_LIMIT, '%.2f s' % took)


def lenient(block):
    return ('<rss><channel>' + block + '</channel></rss>').encode()


def nitter_feed(title, desc):
    return ('<?xml version="1.0"?><rss><channel><title>x / @someone</title><item><title>%s</title>'
            '<guid>123</guid><description><![CDATA[%s]]></description></item></channel></rss>'
            % (title, desc)).encode()


NITTER = {'id': 'x', 'name': 'X', 'handle': 'someone'}

# --- speed: one check per pattern, each on the input that made it slow -------------------

timed('clean: 200,000 characters of < with no >', lambda: d.clean('<' * 200_000))
timed('clean: 100,000 &lt; entities, decoded before the second tag pass',
      lambda: d.clean('&lt;' * 100_000 + 'x', title=True))
timed('clean(inline): 60,000 unclosed <a tags', lambda: d.clean('<a ' * 60_000, inline=True))
timed('parse_feed: 200,000 characters of < in one CDATA description', lambda: d.parse_feed(
    ('<rss><channel><item><title>t</title><link>https://e.test/a</link><description><![CDATA['
     + '<' * 200_000 + ']]></description></item></channel></rss>').encode(), 's', 'S'))
timed('parse_feed: a title of 100,000 &lt; entities', lambda: d.parse_feed(
    ('<rss><channel><item><title>' + '&lt;' * 100_000 + '</title></item></channel></rss>').encode(), 's', 'S'))
timed('parse_lenient: 20,000 <item> tags with no closing tag',
      lambda: d.parse_lenient(lenient('<item><title>a</title></item>' + '<item>' * 20_000), 's', 'S'))
timed('parse_lenient: 40,000 unclosed <item attributes',
      lambda: d.parse_lenient(lenient('<item><title>a</title></item>' + '<item ' * 40_000), 's', 'S'))
timed('parse_lenient: 20,000 <entry> tags closed only by an </item>',
      lambda: d.parse_lenient(lenient('<entry>' * 20_000 + '</item><item><title>a</title></item>'), 's', 'S'))
timed('parse_lenient: 20,000 <title> fields with no closing tag',
      lambda: d.parse_lenient(lenient('<item>' + '<title>' * 20_000 + '</item>'), 's', 'S'))
timed('parse_lenient: 20,000 CDATA openings with no ]]>',
      lambda: d.parse_lenient(lenient('<item><title>' + '<![CDATA[' * 20_000 + '</title></item>'), 's', 'S'))
timed('parse_lenient: 20,000 <category> tags with no closing tag',
      lambda: d.parse_lenient(lenient('<item><title>a</title>' + '<category>' * 20_000 + '</item>'), 's', 'S'))
timed('parse_lenient: a <link tag of 20,000 rel="alternate" with no href',
      lambda: d.parse_lenient(lenient('<item><title>a</title><link ' + 'rel="alternate" ' * 20_000 + '</item>'), 's', 'S'))
timed('parse_lenient: 1,200 <link rel="alternate" tags with no href and no >',
      lambda: d.parse_lenient(lenient('<item><title>a</title>' + '<link rel="alternate" ' * 1_200 + '</item>'), 's', 'S'))
timed('parse_lenient: 20,000 <link tags with no >',
      lambda: d.parse_lenient(lenient('<item><title>a</title>' + '<link ' * 20_000 + '</item>'), 's', 'S'))
timed('parse_feed: malformed XML falls to parse_lenient, 20,000 <item> tags with no closing tag',
      lambda: d.parse_feed(lenient('<item><title>a &broken;</title></item>' + '<item>' * 20_000), 's', 'S'))
timed('nitter_quote: 20,000 <blockquote> tags with no closing tag',
      lambda: d.nitter_quote('<p>x</p>' + '<blockquote>' * 20_000))
timed('parse_nitter: a description of 20,000 <blockquote> tags with no closing tag',
      lambda: d.parse_nitter(nitter_feed('hello', '<p>hello</p>' + '<blockquote>' * 20_000), NITTER, 'n.test'))
timed('parse_nitter: a title of 100,000 double-escaped < entities',
      lambda: d.parse_nitter(nitter_feed('&amp;lt;' * 100_000, '<p>x</p>'), NITTER, 'n.test'))
timed('article_paras: 20,000 <script> tags closed only by a </style>',
      lambda: d.article_paras('<script>' * 20_000 + '</style>'))
timed('article_paras: 40,000 <p> tags with no closing tag', lambda: d.article_paras('<p>' * 40_000))
timed('article_paras: 20,000 <article> tags with no closing tag', lambda: d.article_paras('<article>' * 20_000))
timed('page_parts: 40,000 <p> tags with no closing tag',
      lambda: d.page_parts('<p>' * 40_000, 'https://e.test/a'))


# --- equality: the old patterns, copied as they were, against the new functions ----------

OLD_TAGS = re.compile(r'<[^>]+>')
OLD_INLINE_TAGS = re.compile(r'</?(?:a|span|strong|em|b|i|code)\b[^>]*>', re.I)
OLD_CDATA = re.compile(r'<!\[CDATA\[(.*?)\]\]>', re.S)
OLD_BODY_SKIP = re.compile(r'<(script|style|noscript|nav|header|footer|aside|form|svg|figure)\b[^>]*>.*?</\1\s*>',
                           re.S | re.I)
OLD_ARTICLE_RE = re.compile(r'<article\b[^>]*>(.*?)</article\s*>', re.S | re.I)
OLD_PARA_RE = re.compile(r'<p\b[^>]*>(.*?)</p\s*>', re.S | re.I)


def old_clean(s, title=False, inline=False):
    s = s or ''
    if inline:
        s = OLD_INLINE_TAGS.sub('', s)
    s = OLD_TAGS.sub(' ', s)
    s = html.unescape(s)
    s = OLD_TAGS.sub(' ', s)
    if title:
        s = d.EMOJI.sub('', s)
    return re.sub(r'\s+', ' ', s).strip()


def old_parse_lenient(body, source_id, source_name):
    text = body.decode('utf-8', 'replace') if isinstance(body, bytes) else body

    def xml_text(raw):
        parts, pos = [], 0
        for c in OLD_CDATA.finditer(raw):
            parts.append(html.unescape(raw[pos:c.start()]))
            parts.append(c.group(1))
            pos = c.end()
        parts.append(html.unescape(raw[pos:]))
        return ''.join(parts).strip()

    def field(block, *names):
        for n in names:
            m = re.search(r'<%s\b[^>]*>(.*?)</%s>' % (n, n), block, re.S | re.I)
            if m:
                v = xml_text(m.group(1))
                if v:
                    return v
        return ''

    out = []
    for m in re.finditer(r'<(item|entry)\b[^>]*>(.*?)</\1>', text, re.S | re.I):
        block = m.group(2)
        link = field(block, 'link', 'guid')
        if not link:
            a = (re.search(r'<link\b[^>]*rel="alternate"[^>]*href="([^"]+)"', block)
                 or re.search(r'<link\b[^>]*href="([^"]+)"', block))
            link = a.group(1) if a else ''
        it = d.make_item(
            source_id, source_name, field(block, 'title'), html.unescape(link),
            field(block, 'description', 'summary', 'content'),
            field(block, 'pubDate', 'published', 'updated', 'dc:date'),
            [xml_text(c) for c in re.findall(r'<category\b[^>]*>(.*?)</category>', block, re.S)],
            author=field(block, 'dc:creator', 'author'))
        it['lenient'] = True
        out.append(it)
    if not out:
        raise ValueError('not well-formed XML and no items found')
    return out


def old_nitter_quote(desc):
    m = re.search(r'<blockquote>(.*?)</blockquote>', desc or '', re.S)
    if not m:
        return None
    cite = re.search(r'<cite>\s*<a href="https?://[^/"]+/(\w{1,15})/status/(\d+)', m.group(1))
    if not cite:
        return None
    return {'handle': cite.group(1), 'link': d.X_STATUS % (cite.group(1), cite.group(2))}


def old_article_paras(page):
    page = OLD_BODY_SKIP.sub(' ', page or '')

    def paras(scope):
        out = []
        for p in OLD_PARA_RE.findall(scope):
            t = d.clean(p, inline=True)
            if len(t) >= 40:
                out.append((p, t))
        return out

    def size(ps):
        return len(' '.join(t for _, t in ps))
    whole = paras(page)
    best = max((paras(a) for a in OLD_ARTICLE_RE.findall(page)), key=size, default=[])
    return best if 2 * size(best) >= size(whole) else whole


def answer(fn, *args):
    try:
        return fn(*args)
    except ValueError as e:
        return 'ValueError: %s' % e


# 'ſ' (long s) and 'İ', 'ı' (dotted and dotless i) are the letters re.I
# matches to s and i, so the lower-cased name comparison is tried against them too
ODD = ['ſ', 'İ', 'ı', 'K', '\U0001F600', '\n', '\t']
CLEAN_TOKENS = ['<', '>', '/', 'a', 'A', 'span', 'b', 'i', 'code', 'abbr', ' ', 'x', 'word', '&lt;', '&gt;',
                '&amp;', '&amp;lt;', '&#x3c;', '"', '=', '<a ', '</a>', '<b>', '<>'] + ODD
LENIENT_TOKENS = ['<item', '<ITEM', '<Item', '<entry', '<ENTRY', '</item>', '</entry>', '</ITEM>', '</Entry>',
                  '<items', '<ıtem', '</ıtem>', '<İtem', '</İtem>', '>', ' ', 'x', '<', '/', '"',
                  '<title', '<TITLE', '</title>', '</TITLE>', '<link', '</link>', '<guid>', '</guid>',
                  ' rel="alternate"', ' href="', 'http://a.test/', '<![CDATA[', ']]>', '<category',
                  '</category>', '<CATEGORY', '<description', '</description>', '<summary>', '</summary>',
                  '<pubDate>', 'Mon, 02 Nov 2026 10:00:00 GMT', '</pubDate>', '<dc:creator>', '</dc:creator>',
                  '&amp;', '&lt;b&gt;', '<b>', 'ſ']
LINK_TOKENS = ['<link', '<link ', '<linkx', 'rel="alternate"', ' rel="alternate" ', 'href="', ' href="',
               '"', '>', 'x', 'u', ' ', '<', '=']
QUOTE_TOKENS = ['<blockquote>', '</blockquote>', '<BLOCKQUOTE>', '<cite>', '</cite>', ' ', '\n',
                '<a href="https://h.test/', '<a href="http://', 'user', '/status/', '123', '"', 'x', '<p>',
                '<cite><a href="https://h.test/user/status/123', '<blockquote><cite> <a href="http://h/u/status/9']
PAGE_TOKENS = ['<p', '<P', '<p>', '</p>', '</p >', '</P>', '<pre', '<article', '<article>', '</article>',
               '</article >', '<script', '<script>', '</script>', '<style>', '</STYLE>', '<nav ', '</nav >',
               '<footer>', '</footer>', '<svg', '</svg>', '>', ' ', 'x', 'Exploited in the wild by a group, ',
               '<a href="u">', '</a>', '<b>', '&amp;', '<ſcript>', '</ſcript>', 'ſ', '<figure>',
               '</fİgure>', '<fıgure>', '</figure>',
               '<p>A long paragraph that the reader keeps, more than forty characters.</p>',
               '<p class="x">Another kept paragraph, with <a href="https://e.test/">a link</a> in it.']


def fuzz(name, tokens, new, old, runs, longest, seed):
    rng = random.Random(seed)
    for _ in range(runs):
        s = ''.join(rng.choice(tokens) for _ in range(rng.randint(0, longest)))
        a, b = new(s), old(s)
        if a != b:
            check('same answer: %s on %d random strings' % (name, runs), False, '%r gives %r, was %r' % (s, a, b))
            return
    check('same answer: %s on %d random strings' % (name, runs), True)


for mode in ({}, {'title': True}, {'inline': True}):
    fuzz('clean(%s)' % ', '.join('%s=True' % k for k in mode), CLEAN_TOKENS,
         lambda s: d.clean(s, **mode), lambda s: old_clean(s, **mode), 20_000, 30, 1)
fuzz('parse_lenient', LENIENT_TOKENS, lambda s: answer(d.parse_lenient, s, 's', 'S'),
     lambda s: answer(old_parse_lenient, s, 's', 'S'), 20_000, 40, 2)
for rel in (True, False):
    pattern = (re.compile(r'<link\b[^>]*rel="alternate"[^>]*href="([^"]+)"') if rel
               else re.compile(r'<link\b[^>]*href="([^"]+)"'))
    fuzz('link_href(rel=%s)' % rel, LINK_TOKENS, lambda s: d.link_href(s, rel=rel),
         lambda s: (lambda m: m.group(1) if m else None)(pattern.search(s)), 30_000, 25, 3)
fuzz('nitter_quote', QUOTE_TOKENS, d.nitter_quote, old_nitter_quote, 20_000, 25, 4)
fuzz('article_paras', PAGE_TOKENS, d.article_paras, old_article_paras, 20_000, 40, 5)
fuzz('BODY_SKIP through tag_blocks', PAGE_TOKENS,
     lambda s: [m.span() for m in d.tag_blocks(d.BODY_SKIP, d.BODY_SKIP_OPEN, s)],
     lambda s: [m.span() for m in OLD_BODY_SKIP.finditer(s)], 20_000, 40, 6)
for name, pattern, opener, old, tokens in [
        ('PARA_RE', d.PARA_RE, d.PARA_OPEN, OLD_PARA_RE, PAGE_TOKENS),
        ('ARTICLE_RE', d.ARTICLE_RE, d.ARTICLE_OPEN, OLD_ARTICLE_RE, PAGE_TOKENS),
        ('the feed item pattern', d.LENIENT_ITEM, d.LENIENT_ITEM_OPEN,
         re.compile(r'<(item|entry)\b[^>]*>(.*?)</\1>', re.S | re.I), LENIENT_TOKENS),
        ('the category pattern', d.LENIENT_CATEGORY, d.LENIENT_CATEGORY_OPEN,
         re.compile(r'<category\b[^>]*>(.*?)</category>', re.S), LENIENT_TOKENS),
        ('CDATA', d.CDATA, d.CDATA_OPEN, OLD_CDATA, LENIENT_TOKENS),
        ('the blockquote pattern', d.BLOCKQUOTE, d.BLOCKQUOTE_OPEN,
         re.compile(r'<blockquote>(.*?)</blockquote>', re.S), QUOTE_TOKENS)]:
    fuzz('%s through tag_blocks' % name, tokens,
         lambda s: [(m.span(), m.groups()) for m in d.tag_blocks(pattern, opener, s)],
         lambda s: [(m.span(), m.groups()) for m in old.finditer(s)], 10_000, 40, 7)

# each opening tag_blocks is given must be its pattern's own start, with the same case rule,
# or a later edit to one of the two would skip matches silently
for name, pattern, opener in [('BODY_SKIP', d.BODY_SKIP, d.BODY_SKIP_OPEN), ('ARTICLE_RE', d.ARTICLE_RE, d.ARTICLE_OPEN),
                              ('PARA_RE', d.PARA_RE, d.PARA_OPEN), ('LENIENT_ITEM', d.LENIENT_ITEM, d.LENIENT_ITEM_OPEN),
                              ('LENIENT_CATEGORY', d.LENIENT_CATEGORY, d.LENIENT_CATEGORY_OPEN),
                              ('CDATA', d.CDATA, d.CDATA_OPEN), ('BLOCKQUOTE', d.BLOCKQUOTE, d.BLOCKQUOTE_OPEN)]:
    check('tag_blocks: %s and its opening start alike and share the case rule' % name,
          pattern.pattern.startswith(opener.pattern) and (pattern.flags & re.I) == (opener.flags & re.I),
          (pattern.pattern, opener.pattern))
    # the never-retry shortcut holds only when the body can cross a newline and nothing empty matches
    check('tag_blocks: %s uses re.S and matches no empty string' % name,
          bool(pattern.flags & re.S) and pattern.match('') is None, pattern.pattern)

# the same for every field pair parse_lenient reads with, compiled once per name
for n in ('link', 'guid', 'title', 'description', 'summary', 'content', 'pubDate', 'published', 'updated',
          'dc:date', 'dc:creator', 'author'):
    pattern, opener = d.lenient_field(n)
    check('tag_blocks: the %s field pair starts alike, shares the case rule, uses re.S, matches nothing empty' % n,
          pattern.pattern.startswith(opener.pattern) and (pattern.flags & re.I) == (opener.flags & re.I)
          and bool(pattern.flags & re.S) and pattern.match('') is None and d.lenient_field(n) is d.lenient_field(n),
          pattern.pattern)

# fixed cases the random strings may miss
for s in ['', '<', '>', '<>', 'a < b > c', 'x < y < z > w', '<a href="x>y">t</a>', '<<b>>', 'tail <b']:
    for mode in ({}, {'title': True}, {'inline': True}):
        check('same answer: clean(%r, %s)' % (s, mode), d.clean(s, **mode) == old_clean(s, **mode))
for s in ['<item><title>a</title></item>', '<ITEM><title>a</title></item>', '<item x="1"><title>a</title></ITEM>',
          '<entry><title>a</title></item></entry>', '<item><title><![CDATA[<b>x</b>]]></title></item>',
          '<item><link rel="alternate" href="https://a.test/x"/><title>t</title></item>',
          '<item><link href="h1"/><link rel="alternate" href=""/><link href="h2"></item>',
          '<ſitem><title>a</title></item>']:
    check('same answer: parse_lenient(%r)' % s[:40],
          answer(d.parse_lenient, s, 's', 'S') == answer(old_parse_lenient, s, 's', 'S'))

print()
print('%d failed' % len(failures) if failures else 'all checks passed')
sys.exit(1 if failures else 0)
