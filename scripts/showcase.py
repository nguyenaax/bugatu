# -*- coding: utf-8 -*-
"""What the public showcase build must leave out: every feed that feeds.json marks
"showcase": false, and every trace of it in the run's saved data.

No feed is marked private today: the X accounts, read through volunteer Nitter instances
(docs/how-it-works.md, 'Social posts'), ship on the public snapshot pages like any other
feed and are marked "showcase": true. The filter stays as a guard for a feed marked
private later. The public render (public_render.py) passes feeds.json and each saved
issue it uses through it, and refuses to render if anything would change:

    clean = showcase.Filter(showcase.load_feeds())
    clean.feeds()          feeds.json without the private feeds
    clean.issue(data)      a saved issue, state/issues/<date>.json, before rendering it
    clean.stories(s)       state/stories.json
    clean.names_register(n)  state/names.json
    clean.seen(s)          state/seen.json
    clean.scan_text(t)     [markers] a code, docs or config file would publish

The filter covers data, not code: the scripts, docs, keys.json and test fixtures name
these accounts in comments and examples, and the build has to scrub or gate them on its
own (scan_text finds them).

Who is private. Only X feeds can be: the filter knows an X account by its handle and
post links, and refuses (ShowcaseConfigError) a private feed of any other kind rather
than filter it part way. A feed whose "showcase" is set to anything but true, so a typo such as
"false" in quotes keeps a feed out rather than letting it in, in feeds.json's "feeds"
or its "retired_feeds": a feed taken out of the run moves there with its id, name and
showcase mark (and a private X feed with its handle and platform), so old saved data
that still names it is filtered, or kept, as before. X is read only through Nitter, so
while no showcase feed reads X, any feed named 'Author, X', any X post link saved bare
in a list and any host name starting 'nitter.' counts as private too, recorded or not.
And a feed the output still names that feeds.json does not know at all, live or retired
(a post or item's source, a feed row, a seen.json feed entry, a run-log gap, error or
x_feeds name), stops the build: a private feed deleted instead of retired cannot pass
under its own name.

Each call returns a new copy and never changes its input. What it removes:
- a dict whose source, source_id or id, or a feed row's name, is a private feed's (in
  any letter case): posts, items, health rows, Sources rows, failed rows, story
  first-post records;
- a dict whose link or key is one of a private account's X post links: a card's
  first-post line, which carries only its text and link;
- a map entry keyed by a private feed's id or name (seen.json's feeds, a run's errors
  and x_feeds; an x_feeds left empty goes too, other maps stay as {});
- in a list: a private account's X post link (a seen link), the first-post line
  'First posted on X by <handle>, <date>' (a compact row's note), a private feed's bare
  name or id, and a [source, ...] pair that opens on a private feed's name;
- feeds.json's Nitter instance list while no showcase feed reads through Nitter.

Each call then searches its own output, keys and values both, for a private feed's name,
id, handle or a Nitter host as a whole word. A trace still left anywhere (a handle in
free text, a shape this file does not know) raises ShowcaseLeak with where it is,
instead of returning: a build that would publish a trace stops for a person to look,
even when the trace is a showcase source naming the researcher. An issue's feed and
post counts, and each card's 'N social posts', come down by what was removed, so its
pages still add up.
"""
import copy, io, json, os, re

HERE = os.path.dirname(os.path.abspath(__file__))
FEEDS = os.path.join(HERE, 'feeds.json')

# X has no feed of its own: digest.py reads every 'platform': 'X' feed through Nitter
NITTER_PLATFORM = 'x'
# a Nitter instance's host, recorded in feeds.json or not ('nitter.netbub.com')
NITTER_HOST = r'nitter(?:\.[a-z0-9-]+)*\.[a-z]{2,}'
# a dict that is a feed row (health, Sources, failed, feeds.json), whose name is a feed's
FEED_ROW_KEYS = ('state', 'error', 'kind', 'platform', 'url', 'handle')
# the per-feed maps that go when the filter empties them: the run log's x_feeds exists only
# for X feeds; a run's errors stay as {} like every other run's
DROP_EMPTIED = ('x_feeds',)
UNRECORDED = 'unrecorded feed '


class ShowcaseConfigError(ValueError):
    """feeds.json marks a feed private in a way the filter cannot honor in full."""


class ShowcaseLeak(ValueError):
    """A private feed's trace that the filter could not remove, or a feed feeds.json does
    not know. leaks: [(path, marker)]; an unknown feed's marker starts 'unrecorded feed '."""

    def __init__(self, what, leaks):
        self.leaks = leaks
        shown = '; '.join('%s names %r' % (p, m) for p, m in leaks[:5])
        more = ' and %d more' % (len(leaks) - 5) if len(leaks) > 5 else ''
        unknown = any(m.startswith(UNRECORDED) for _, m in leaks)
        private = any(not m.startswith(UNRECORDED) for _, m in leaks)
        why = ' and '.join(w for w, on in (
            ('a feed marked showcase: false', private),
            ("a feed feeds.json does not know (add it to 'feeds' or 'retired_feeds')", unknown)) if on)
        super().__init__('%s still names %s: %s%s' % (what, why, shown, more))


def load_feeds(path=FEEDS):
    with io.open(path, encoding='utf-8') as f:
        return json.load(f)


def is_private(feed):
    return 'showcase' in feed and feed['showcase'] is not True


def _fold(v):
    return v.casefold() if isinstance(v, str) else None


def _strs(feeds, field):
    return {_fold(f[field]) for f in feeds if isinstance(f, dict) and isinstance(f.get(field), str) and f[field]}


# a dict emptied only because every key named a private feed (seen.json's x_feeds)
_EMPTIED = object()


class Filter:
    def __init__(self, feeds_json):
        self.feeds_json = feeds_json
        feeds = [f for f in feeds_json.get('feeds') or [] if isinstance(f, dict)]
        retired = [f for f in feeds_json.get('retired_feeds') or [] if isinstance(f, dict)]
        self.kept = [f for f in feeds if not is_private(f)]
        private = [f for f in feeds + retired if is_private(f)]
        for f in private:
            who = f.get('id') or f.get('name')
            x = _fold(f.get('platform')) == NITTER_PLATFORM or \
                (isinstance(f.get('name'), str) and _fold(f['name']).endswith(', ' + NITTER_PLATFORM))
            # the filter knows an X account by its handle and post links; it has no such
            # marker for another platform's account or a news feed's items and counts, so
            # it refuses one rather than filter it part way
            if not x:
                raise ShowcaseConfigError('feed %r is marked private, but only X feeds can be private until '
                                          'showcase.py handles its kind of feed' % who)
            # without its handle, a private X account's posts and mentions would pass unseen
            if not (isinstance(f.get('handle'), str) and f['handle']):
                raise ShowcaseConfigError('private X feed %r has no handle; the filter needs it' % who)
        self.names, self.ids = _strs(private, 'name'), _strs(private, 'id')
        self.handles = sorted(_strs(private, 'handle'))
        # showcase X accounts, live or retired: never private by the 'Author, X' rule
        shown = [f for f in feeds + retired if not is_private(f)]
        self.shown_names = _strs(shown, 'name')
        self.shown_handles = _strs(shown, 'handle')
        # every feed the run may name, live or retired, showcase or private, for the check
        # that no unrecorded feed reaches the showcase
        self.known_names = _strs(feeds + retired, 'name')
        self.known_ids = _strs(feeds + retired, 'id')
        kept_platforms = _strs(self.kept, 'platform')
        self.nitter_kept = NITTER_PLATFORM in kept_platforms
        # X is read only through Nitter, so while no showcase feed reads X, 'Author, X' is
        # private even unrecorded; other platforms go only by the feeds named
        self.platforms = {NITTER_PLATFORM} - kept_platforms
        # the instances are a trace only while every feed that reads through them is private
        self.hosts = set() if self.nitter_kept else \
            {_fold(h) for h in feeds_json.get('nitter_instances') or [] if isinstance(h, str) and h}
        # a private account's X post link, which a card's first-post line carries without a source
        self.post_link = re.compile(r'(?<![\w.-])(?:(?:www|mobile)\.)?(?:x|twitter)\.com/(?:%s)(?![\w])'
                                    % '|'.join(map(re.escape, self.handles)), re.I) if self.handles else None
        # digest.py's first_post_line, 'First posted on X by <handle>, Nov 11', for a private
        # platform or a private feed ('who, platform' read back as 'on platform by who,')
        lines = [r'on (?:%s) by ' % '|'.join(map(re.escape, sorted(self.platforms)))] if self.platforms else []
        lines += [r'on %s by %s,' % (re.escape(n.rsplit(', ', 1)[1]), re.escape(n.rsplit(', ', 1)[0]))
                  for n in sorted(self.names) if ', ' in n]
        lines += [r'by %s,' % re.escape(n) for n in sorted(self.names) if ', ' not in n]
        self.first_post = re.compile(r'^First posted (?:%s)' % '|'.join(lines), re.I) if lines else re.compile(r'(?!)')
        # each word whole, so a handle such as 0xsha does not fire on 0xsha256; a handle
        # alone is a trace too ('First posted on X by <handle>' in a lane reason)
        words = sorted(self.names | self.ids | self.hosts | set(self.handles), key=len, reverse=True)
        parts = [r'(?<![\w])%s(?![\w])' % re.escape(w) for w in words]
        if not self.nitter_kept:
            # a dot may come before ('rss.nitter.example.net'), a letter or dash may not
            parts.append(r'(?<![\w-])%s(?![\w-])' % NITTER_HOST)
        if self.platforms:
            parts.append(r'First posted on (?:%s) by' % '|'.join(map(re.escape, sorted(self.platforms))))
        # any X post link, saved bare in a list (seen.json's seen links), came through Nitter
        # while no showcase feed reads X, whether or not feeds.json still names the account
        self.any_x_link = re.compile(r'^https?://(?:(?:www|mobile)\.)?(?:x|twitter)\.com/(\w+)/status/\d+\S*$', re.I) \
            if NITTER_PLATFORM in self.platforms else None
        # nothing private means nothing is a trace; an empty pattern would match everything
        self.pattern = re.compile('|'.join(parts), re.I) if parts else None
        self._key_words = self.ids | self.hosts
        self._list_words = self.names | self.ids | self.hosts

    # ------------------------------------------------------------------ what a trace is

    def markers(self):
        """Lowercase strings that would show a private feed on a rendered page: its name,
        id and handle, and the recorded Nitter hosts. A handle can sit inside a longer
        word on a page, so a hit is worth a look, not proof. scan_text is the exact test."""
        return sorted(self.names | self.ids | self.hosts | set(self.handles))

    def scan_text(self, text):
        """The private feeds' names, ids, handles and Nitter hosts in a text, as whole
        words: what a code, docs or config file the build ships would publish."""
        return [m.group(0) for m in self.pattern.finditer(text)] if self.pattern and isinstance(text, str) else []

    def _private_name(self, v):
        v = _fold(v)
        return bool(v) and (v in self.names or (', ' in v and v.rsplit(', ', 1)[1] in self.platforms
                                                and v not in self.shown_names))

    def _bare_x_link(self, s):
        """An X post link saved bare, from an account that is not a showcase one."""
        m = self.any_x_link.match(s) if self.any_x_link and isinstance(s, str) else None
        return bool(m) and _fold(m.group(1)) not in self.shown_handles

    def _owned(self, d):
        """Whether a saved dict came from a private feed."""
        if self._private_name(d.get('source')):
            return True
        if self._private_name(d.get('name')) and (_fold(d.get('name')) in self.names
                                                  or any(k in d for k in FEED_ROW_KEYS)):
            return True
        if any(_fold(d.get(k)) in self.ids for k in ('source_id', 'id')):
            return True
        if self.post_link and any(isinstance(d.get(k), str) and self.post_link.search(d[k]) for k in ('link', 'key')):
            return True
        # a card's first-post line, {text, link} and nothing else, whose account feeds.json
        # may no longer name; a post that merely opens on the same words is not one
        if isinstance(d.get('text'), str) and self.first_post.match(d['text']) and 'link' in d \
                and (set(d) <= {'text', 'link'}
                     or self._bare_x_link(d['link'])):
            return True
        via = d.get('via')
        return bool(not self.nitter_kept and isinstance(via, str)
                    and re.search(r'(?<![\w-])%s(?![\w-])' % NITTER_HOST, via, re.I))

    def _key(self, k):
        return isinstance(k, str) and (_fold(k) in self._key_words or self._private_name(k))

    def _list_entry(self, s):
        """Whether a string in a list is a private feed's own generated entry, to drop."""
        return (_fold(s) in self._list_words or bool(self.first_post.match(s))
                or bool(self.post_link and self.post_link.search(s) and not re.search(r'\s', s))
                or self._bare_x_link(s))

    def leaks(self, obj, path='$'):
        """[(path, marker)] for every key or string in obj that still names a private feed."""
        out = []
        if self.pattern is None:
            return out
        if isinstance(obj, dict):
            for k, v in obj.items():
                p = '%s.%s' % (path, k)
                m = self.pattern.search(k) if isinstance(k, str) else None
                if m:
                    out.append((p, m.group(0)))
                out += self.leaks(v, p)
        elif isinstance(obj, list):
            for i, v in enumerate(obj):
                out += self.leaks(v, '%s[%d]' % (path, i))
        elif isinstance(obj, str):
            m = self.pattern.search(obj)
            if m:
                out.append((path, m.group(0)))
        return out

    # ------------------------------------------------------------------ the strip

    def _strip(self, o):
        if isinstance(o, dict):
            out, by_key = {}, 0
            for k, v in o.items():
                if self._key(k):
                    by_key += 1
                    continue
                if isinstance(v, dict) and self._owned(v):
                    continue
                nv = self._strip(v)
                if nv is _EMPTIED:
                    if k in DROP_EMPTIED:
                        continue
                    nv = {}
                # the run log writes gaps only when there are some (digest.py run_facts)
                if k == 'gaps' and isinstance(v, list) and v and nv == []:
                    continue
                out[k] = nv
            return _EMPTIED if o and by_key == len(o) else out
        if isinstance(o, list):
            out = []
            for v in o:
                if isinstance(v, dict) and self._owned(v):
                    continue
                if isinstance(v, str) and self._list_entry(v):
                    continue
                # a [source, link] pair (ai_groups offered): a private feed's name, or an
                # 'Author, X' paired with an X link; a post's [story title, id] stays
                if isinstance(v, list) and v and isinstance(v[0], str) and (
                        _fold(v[0]) in self.names
                        or (self._private_name(v[0]) and len(v) > 1 and isinstance(v[1], str)
                            and self._bare_x_link(v[1]))):
                    continue
                nv = self._strip(v)
                out.append({} if nv is _EMPTIED else nv)
            return out
        return o

    def _clean(self, obj, what, unknown=None):
        out = self._strip(copy.deepcopy(obj))
        if out is _EMPTIED:
            out = {}
        found = self.leaks(out) + (unknown(out) if unknown else [])
        if found:
            raise ShowcaseLeak(what, found)
        return out

    def _unknown(self, found, path, name=None, fid=None):
        """A feed the output still names that feeds.json does not know, live or retired: a
        private feed deleted instead of retired would otherwise pass under its id or name."""
        if isinstance(name, str) and _fold(name) not in self.known_names:
            found.append((path, UNRECORDED + name))
        if isinstance(fid, str) and _fold(fid) not in self.known_ids:
            found.append((path, UNRECORDED + fid))

    def _unknown_walk(self, o, path, found):
        """Every place the saved data names a feed: a post or item's source and source_id,
        a feed row's name (and a health row's id), and the run log's per-feed errors,
        x_feeds and gaps."""
        if isinstance(o, dict):
            self._unknown(found, path, name=o.get('source'), fid=o.get('source_id'))
            if 'name' in o and any(k in o for k in FEED_ROW_KEYS):
                self._unknown(found, path, name=o['name'], fid=o.get('id') if 'kind' in o else None)
            for k, v in o.items():
                p = '%s.%s' % (path, k)
                if k in ('errors', 'x_feeds') and isinstance(v, dict):
                    for name in v:
                        self._unknown(found, p, name=name)
                elif k == 'gaps' and isinstance(v, list):
                    for name in v:
                        self._unknown(found, p, name=name)
                self._unknown_walk(v, p, found)
        elif isinstance(o, list):
            for i, v in enumerate(o):
                self._unknown_walk(v, '%s[%d]' % (path, i), found)

    def _unknown_data(self, out):
        found = []
        self._unknown_walk(out, '$', found)
        return found

    def _unknown_seen(self, out):
        found = self._unknown_data(out)
        for k in out.get('feeds') or {} if isinstance(out.get('feeds'), dict) else {}:
            self._unknown(found, '$.feeds.%s' % k, fid=k)
        return found

    # ------------------------------------------------------------------ the files

    def feeds(self):
        """feeds.json without the private feeds, the retired list and its comment, and the
        Nitter instance list and its comment once no showcase feed reads through it."""
        out = {k: copy.deepcopy(v) for k, v in self.feeds_json.items()
               if k != 'feeds' and 'retired_feeds' not in k
               and not (not self.nitter_kept and 'nitter_instances' in k)}
        if 'feeds' in self.feeds_json:
            out['feeds'] = copy.deepcopy(self.kept)
        return self._clean(out, 'feeds.json')

    def issue(self, data):
        """A saved issue without the private feeds, its counts brought down to match."""
        out = self._clean(data, 'issue %s' % data.get('date', '?'), self._unknown_data)
        _recount(data, out)
        return out

    def stories(self, stories):
        return self._clean(stories, 'stories.json', self._unknown_data)

    def names_register(self, reg):
        """state/names.json, filtered like stories.json. Named so, not names(), because
        self.names is the private feeds' names. Its entries are keyed by name and hold no
        'name' field, so none reads as a feed row. Posts never teach names, so a register
        from the daily run passes unchanged; a sighting or teacher from a private feed is
        stripped, or the build stops on what is left."""
        return self._clean(reg, 'names.json', self._unknown_data)

    def seen(self, seen):
        return self._clean(seen, 'seen.json', self._unknown_seen)


def _card_posts(d):
    return {p.get('link') for ln in d.get('lanes') or [] if isinstance(ln, dict) for c in ln.get('cards') or []
            if isinstance(c, dict) for p in c.get('social') or [] if isinstance(p, dict)}


SOCIAL_SUFFIX = re.compile(r' · (\d+) social posts?$')


def _recount_cards(before, after):
    """Each card's 'N social posts' (digest.py's issue_data, shown under the card title)
    down by the posts the filter took off that card; gone when none is left."""
    for lb, la in zip(before.get('lanes') or [], after.get('lanes') or []):
        if not (isinstance(lb, dict) and isinstance(la, dict)):
            continue
        # paired by card id, so a card the filter removed cannot shift the rest
        cards_b = [c for c in lb.get('cards') or [] if isinstance(c, dict)]
        by_id = {c.get('id'): c for c in cards_b if isinstance(c.get('id'), str)}
        for pos, ca in enumerate(c for c in la.get('cards') or [] if isinstance(c, dict)):
            cb = by_id.get(ca.get('id')) if isinstance(ca.get('id'), str) else \
                (cards_b[pos] if pos < len(cards_b) and len(cards_b) == len(la.get('cards') or []) else None)
            if cb is None or not isinstance(ca.get('counts'), str):
                continue
            gone = len(cb.get('social') or []) - len(ca.get('social') or [])
            m = SOCIAL_SUFFIX.search(ca['counts'])
            if gone and m:
                left = int(m.group(1)) - gone
                ca['counts'] = ca['counts'][:m.start()] + (
                    ' · %d social post%s' % (left, '' if left == 1 else 's') if left > 0 else '')


def _recount(before, after):
    """Bring an issue's counts down by what the filter removed, and drop a Sources group
    the filter left with no feeds. Counts the issue never had stay absent."""
    _recount_cards(before, after)
    if isinstance(after.get('sources'), list):
        after['sources'] = [s for s in after['sources']
                            if not (isinstance(s, dict) and 'feeds' in s and not s['feeds'])]

    def rows(d):
        return sum(len(s.get('feeds') or []) for s in d.get('sources') or [] if isinstance(s, dict))

    def row_names(d):
        return {r.get('name') for s in d.get('sources') or [] if isinstance(s, dict)
                for r in s.get('feeds') or [] if isinstance(r, dict)}

    removed_rows = rows(before) - rows(after)
    gone_rows = row_names(before) - row_names(after)
    inputs = after.get('inputs')
    inputs_b = before.get('inputs') if isinstance(before.get('inputs'), dict) else {}
    if isinstance(inputs, dict) and isinstance(inputs.get('nfeeds'), int):
        inputs['nfeeds'] -= len(inputs_b.get('health') or []) - len(inputs.get('health') or [])
    counts = after.get('counts')
    if not isinstance(counts, dict):
        return
    # a removed failure lowers loaded's deduction only when its Sources row went too
    kept_failed = {r.get('name') for r in after.get('failed') or [] if isinstance(r, dict)}
    removed_failed = sum(1 for r in before.get('failed') or [] if isinstance(r, dict)
                         and r.get('name') not in kept_failed and r.get('name') in gone_rows)
    if isinstance(counts.get('feeds'), int):
        counts['feeds'] -= removed_rows
    if isinstance(counts.get('loaded'), int):
        counts['loaded'] -= removed_rows - removed_failed
    social = counts.get('social')
    if not isinstance(social, dict):
        return

    def tally(d):
        return sum(t['count'] for t in d.get('social_left_out_counts') or []
                   if isinstance(t, dict) and isinstance(t.get('count'), int))
    gone = {'on_cards': len(_card_posts(before) - _card_posts(after)),
            'panel': len(before.get('social') or []) - len(after.get('social') or []),
            'left_out': len(before.get('social_left_out') or []) - len(after.get('social_left_out') or [])
            + tally(before) - tally(after)}
    # social.ai_matched stays: digest.py never offers an X (mirror) post to AI grouping
    for k, n in gone.items():
        if isinstance(social.get(k), int):
            social[k] -= n
    if isinstance(social.get('posts'), int):
        social['posts'] -= sum(gone.values())
