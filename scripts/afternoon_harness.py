# -*- coding: utf-8 -*-
"""Shared fixtures for the afternoon update's checks (test_afternoon_pr1.py,
test_afternoon_pr2.py and afternoon_pr3_checks.py).

Not a suite of its own. The check files were named outside .github/run_tests.py's
test_*.py pattern on purpose: they fail until the afternoon update is built (step 3 of
spec, plan, failing tests, code), and a failing suite would turn the GitHub Tests check
red. Each pull request renames its own file to test_afternoon_pr<N>.py when its code
lands, which registers it; PR 1's and PR 2's have been.

What is here:
  * a sandbox per check: temp state/ and digests/ folders, the clock pinned, fetch() and
    the X reader stubbed, no model key, no network, and every module global the checks
    touch put back afterwards;
  * fixed feeds for one winter day, 2026-11-18 (EST: 9:00 AM ET is 14:00 UTC, 5:02 PM ET
    is 22:02 UTC), with the day before and the next morning;
  * a stand-in model that answers each kind of call from the items it is offered;
  * update(), the one place that calls digest.run_update the way the plan says main()
    will (plan section 3). If PR 2 gives run_update a different shape, change it here;
  * first_run(), the scenario the first-run baseline in fixtures/first-run/ was captured
    from with today's code (capture_first_run), shared so the checks and the capture can
    never disagree.

The checks follow section 10 of the afternoon update's plan, approved 2026-11-18.
"""
import argparse, contextlib, hashlib, html as html_mod, io, json, os, re, shutil, sys, tempfile, time, traceback
from datetime import datetime, timezone, timedelta

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import digest as d  # noqa: E402
import issue  # noqa: E402
import priority  # noqa: E402
import published  # noqa: E402
import research  # noqa: E402
import summary  # noqa: E402

# the tester's own backup folder, research folder, cve-reports clone and model key never
# reach a check (the same guards as the top of test_digest.py)
os.environ.pop(d.BACKUP_ENV, None)
os.environ.pop(research.ENV, None)
os.environ[published.ENV] = os.path.join(HERE, 'no-such-cve-reports-clone')
os.environ.pop('GEMINI_API_KEY', None)


def _no_network(url, **kw):
    raise OSError('no network in the offline checks')


d.fetch_page = _no_network
d.lookups.get_json = _no_network
d.lookups.PAUSE = 0

with io.open(os.path.join(HERE, 'keys.json'), encoding='utf-8') as f:
    KEYS = json.load(f)
PROFILE = priority.load_profile(os.path.join(HERE, 'profile.json'))
with io.open(os.path.join(HERE, 'feeds.json'), encoding='utf-8') as f:
    FEEDS_JSON = json.load(f)
FEED_URL = {x['name']: x.get('url') for x in FEEDS_JSON['feeds']}
X_FEEDS = [x for x in FEEDS_JSON['feeds'] if x.get('platform') == 'X']
FIXTURES = os.path.join(HERE, 'fixtures', 'first-run')


# ------------------------------------------------------------------------- the clock

def U(y, mo, dd, h, mi=0):
    return datetime(y, mo, dd, h, mi, tzinfo=timezone.utc)


DAY_BEFORE, DAY, NEXT_DAY = '2026-11-17', '2026-11-18', '2026-11-19'
T_BEFORE = U(2026, 11, 17, 14)        # the day before's 9:00 AM ET run
T_FIRST = U(2026, 11, 18, 14)         # the first edition, 9:00 AM ET
T_UPDATE = U(2026, 11, 18, 22, 2)     # the update, 5:02 PM ET
T_UPDATE2 = U(2026, 11, 18, 23, 10)   # a second update the same day, 6:10 PM ET
T_FLIP_RUN = U(2026, 11, 19, 0, 30)   # 7:30 PM ET on Nov 18: after the date flip
T_NEXT = U(2026, 11, 19, 14)          # the next morning's first edition


def iso(t):
    return t.isoformat()


# ------------------------------------------------------------------------ feed text

EMPTY_RSS = b'<?xml version="1.0"?><rss version="2.0"><channel><title>t</title></channel></rss>'


def rss(rows):
    """rows: (title, link, summary, published datetime or None)."""
    out = []
    for t, link, s, when in rows:
        date = '<pubDate>%s</pubDate>' % when.strftime('%a, %d %b %Y %H:%M:%S +0000') if when else ''
        out.append('<item><title>%s</title><link>%s</link><description>%s</description>%s</item>' % (
            html_mod.escape(t, quote=False), html_mod.escape(link), html_mod.escape(s, quote=False), date))
    return ('<?xml version="1.0"?><rss version="2.0"><channel><title>t</title>%s</channel></rss>'
            % ''.join(out)).encode('utf-8')


def kev_entry(cve, vendor, product, added, name, forensic='No', desc='A vulnerability.'):
    return {'cveID': cve, 'vendorProject': vendor, 'product': product, 'vulnerabilityName': name,
            'dateAdded': added, 'shortDescription': desc, 'dueDate': '2026-12-09',
            'knownRansomwareCampaignUse': 'Unknown', 'forensicTriage': forensic, 'cwes': []}


OLD_KEV = kev_entry('CVE-2025-1111', 'Old', 'Thing', '2026-09-01', 'Old Thing Vulnerability')
PHP_KEV = kev_entry('CVE-2026-109618', 'PHP Group', 'PHP', DAY, 'PHP Memory Corruption Vulnerability', forensic='Yes',
                    desc='PHP contains a memory corruption vulnerability.')
# CISA turned the PHP entry's compromise check off later the same day (Q9's case)
PHP_KEV_PM = dict(PHP_KEV, forensicTriage='No')
# The PHP entry's story title. 'PHP' until names P2 (2026-11-25): keys.json lists
# CVE-2026-109618 under PHP2Shell, so the bind gives the story that name and the KEV item
# carrying the id titles it (the rules for listed names, approved 2026-11-25).
PHP_TITLE = 'PHP2Shell'
FORTI_KEV = kev_entry('CVE-2026-7001', 'Fortinet', 'FortiWeb', DAY, 'Fortinet FortiWeb Authentication Bypass Vulnerability',
                      desc='Fortinet FortiWeb contains an authentication bypass vulnerability.')


def kev_json(entries, released, version):
    return json.dumps({'title': 'CISA Catalog of Known Exploited Vulnerabilities', 'catalogVersion': version,
                       'dateReleased': released, 'count': len(entries), 'vulnerabilities': entries}).encode()


KEV_BEFORE = kev_json([OLD_KEV], '2026-11-16T19:02:11.000Z', '2026.11.16')
KEV_MORNING = kev_json([OLD_KEV, PHP_KEV], '2026-11-18T13:05:12.345Z', '2026.11.18')
KEV_AFTERNOON = kev_json([OLD_KEV, PHP_KEV_PM, FORTI_KEV], '2026-11-18T20:41:07.120Z', '2026.11.18.1')
KEV_RELEASE_MORNING = {'released': '2026-11-18T13:05:12.345Z', 'version': '2026.11.18'}
KEV_RELEASE_AFTERNOON = {'released': '2026-11-18T20:41:07.120Z', 'version': '2026.11.18.1'}


def nitter_rss(handle, posts, host):
    """posts: (status id, text, published datetime)."""
    items = ''.join(
        '<item><title>%s</title><dc:creator>@%s</dc:creator><description><![CDATA[<p>%s</p>]]></description>'
        '<pubDate>%s</pubDate><guid isPermaLink="false">%s</guid>'
        '<link>https://%s/%s/status/%s#m</link></item>' % (
            html_mod.escape(t, quote=False), handle, html_mod.escape(t, quote=False),
            when.strftime('%a, %d %b %Y %H:%M:%S GMT'), gid, host, handle, gid)
        for gid, t, when in posts)
    return ('<?xml version="1.0" encoding="UTF-8"?><rss xmlns:atom="http://www.w3.org/2005/Atom" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/" version="2.0"><channel>'
            '<title>Some Name / @%s</title><link>https://%s/%s</link>%s</channel></rss>' % (
                handle, host, handle, items)).encode('utf-8')


OLD_X = U(2026, 1, 1, 12)


class FeedSet(object):
    """What one run's fetch returns: rows by feed name, the KEV body, posts by X handle,
    and the Nitter instance names the X reader reports. A feed named in fail raises."""

    def __init__(self, rows=None, kev=KEV_MORNING, x=None, x_via='nitter.one.test, checked against nitter.two.test',
                 fail=()):
        self.rows, self.kev, self.x, self.x_via, self.fail = dict(rows or {}), kev, dict(x or {}), x_via, set(fail)

    def plus(self, rows=None, kev=None, x=None, x_via=None, fail=None):
        """A copy with more rows (added to the same feeds), another KEV body, X posts or failures."""
        merged = {k: list(v) for k, v in self.rows.items()}
        for k, v in (rows or {}).items():
            merged.setdefault(k, []).extend(v)
        xs = {k: list(v) for k, v in self.x.items()}
        for k, v in (x or {}).items():
            xs.setdefault(k, []).extend(v)
        return FeedSet(merged, self.kev if kev is None else kev, xs, x_via or self.x_via,
                       self.fail if fail is None else fail)

    def links(self):
        return {d.normalize_url(r[1]) for rows in self.rows.values() for r in rows}


def links_of(*sets_of_rows):
    """The seen keys of the given {feed: rows} dicts."""
    return {d.normalize_url(r[1]) for rows in sets_of_rows for v in rows.values() for r in v}


# ----------------------------------------------------------------- the scenario day
# Times are the items' publication times. Every story has its own CVE id (2026-7001 and
# up), so the stories never touch each other unless a fixture means them to.

def at(h, mi=0, day=18):
    return U(2026, 11, day, h, mi)


BEFORE_ROWS = {
    'The Register': [('Ivanti EPMM CVE-2026-7002 flaw disclosed', 'https://reg.test/ivanti-disclosed',
                      'Ivanti disclosed a flaw in Endpoint Manager Mobile.', at(10, 0, 17))],
    'BleepingComputer': [('Openfire CVE-2026-7015 rumored to be exploited', 'https://bc.test/openfire-rumor',
                          'Openfire admins are told to update.', at(11, 0, 17))],
}

MORNING_ROWS = {
    'BleepingComputer': [
        ('Fortinet patches FortiWeb flaw CVE-2026-7001', 'https://bc.test/fortiweb-patch',
         'Fortinet released fixes for FortiWeb.', at(9)),
        ('SonicWall warns of new SSL-VPN MFA bypass flaw exploited in attacks', 'https://bc.test/sonicwall-mfa',
         'SonicWall has released security updates to fix an SSL-VPN authentication bypass flaw in SonicOS firewalls '
         'exploited in attacks.', at(11, 30)),
        ('Trojanized Acme Widget extension exploited to plant backdoors', 'https://bc.test/widget-trojan',
         'A malicious Acme Widget update was exploited against developers.', at(10, 15)),
        ('Openfire CVE-2026-7015 patch released', 'https://bc.test/openfire-patch', 'Openfire fixed the flaw.', at(8, 45)),
    ],
    'SecurityWeek': [
        ('FortiWeb CVE-2026-7001 fix released for admins', 'https://sw.test/fortiweb-fix',
         'Admins should apply the FortiWeb update.', at(10)),
        ('SonicWall SonicOS CVE-2026-7003 exploited in attacks', 'https://sw.test/sonicos-exploited',
         'SonicWall SonicOS firewalls were hit by attackers.', at(11)),
    ],
    'The Hacker News': [
        ('Ivanti EPMM CVE-2026-7002 patch released', 'https://thn.test/ivanti-patch',
         'Ivanti shipped a fix for Endpoint Manager Mobile.', at(9, 30)),
        ('SonicWall SonicOS CVE-2026-7003 attacks spread to more firewalls', 'https://thn.test/sonicos-spread',
         'Attacks on SonicWall SonicOS firewalls spread.', at(10, 30)),
    ],
    'Cybersecurity Dive': [
        ('Citrix patches NetScaler CVE-2026-7006 flaw', 'https://csd.test/netscaler-patch',
         'Citrix released fixes for NetScaler ADC.', at(8)),
        ('Delta crew exploited Zyxel devices in attacks', 'https://csd.test/delta-zyxel',
         'The Delta crew hit Zyxel NAS boxes.', at(9, 20)),
    ],
    'The Register': [
        ('Grafana CVE-2026-7008 flaw patched', 'https://reg.test/grafana-patch', 'Grafana Labs fixed a flaw.', at(8, 30)),
        ('Delta crew campaign exploited home routers', 'https://reg.test/delta-routers',
         'The Delta crew campaign exploited home routers.', at(9, 40)),
    ],
    'Dark Reading': [
        ('Acme Widget marketplace compromise exploited in attacks', 'https://dr.test/widget-market',
         'Attackers exploited the Acme Widget listing.', at(10, 45)),
        ('Microsoft Exchange CVE-2026-7011 exploited in attacks', 'https://dr.test/exchange',
         'Attackers exploited Microsoft Exchange servers.', at(7)),
        ('Beta Plugin backdoor exploited in attacks on sites', 'https://dr.test/beta-backdoor',
         "A Beta Plugin backdoor was used in attacks on developers' sites.", at(9, 50)),
    ],
    'The Record': [
        # no flaw and no attack named: the first edition's Left out row
        ('Ransom gang leaks hotel guest data', 'https://rec.test/hotel-leak', 'A gang leaked hotel guest data.',
         at(8, 15)),
        ('Gamma Portal breach exploited by attackers', 'https://rec.test/gamma-breach',
         'Attackers exploited the Gamma Portal.', at(12)),
        ('Microsoft Exchange CVE-2026-7011 attacks hit agencies', 'https://rec.test/exchange',
         'Microsoft Exchange servers at agencies were hit.', at(7, 30)),
        ('Beta Plugin compromise exploited against site owners', 'https://rec.test/beta-compromise',
         'The Beta Plugin was compromised and exploited against site owners.', at(10, 5)),
    ],
    'Cisco Talos': [('VMware vCenter CVE-2026-7012 flaw analysis', 'https://talos.test/vcenter',
                     'Talos looked at a VMware vCenter flaw.', at(6))],
    'Rapid7': [('VMware vCenter CVE-2026-7012 analysis and detection', 'https://r7.test/vcenter',
                'Rapid7 analysed the VMware vCenter flaw.', at(6, 30))],
}

AFTERNOON_ROWS = {
    'The Register': [
        ('Fortinet FortiWeb CVE-2026-7001 patch: what admins need to know', 'https://reg.test/fortiweb-admins',
         'What FortiWeb admins need to know about the patch.', at(16)),
        ('SonicWall SMA zero-day CVE-2026-7004 exploited in attacks', 'https://reg.test/sma-zero-day',
         'Attackers hit SonicWall SMA 100 appliances.', at(19)),
    ],
    'Dark Reading': [
        ('FortiWeb bug CVE-2026-7001 explained', 'https://dr.test/fortiweb-explained',
         'An explainer on the FortiWeb bug.', at(17)),
        ('Gamma Portal intrusion exploited, more victims', 'https://dr.test/gamma-intrusion',
         'More victims of the Gamma Portal intrusion were found.', at(18, 30)),
    ],
    'SecurityWeek': [
        ('Ivanti EPMM CVE-2026-7002 exploited in attacks', 'https://sw.test/ivanti-exploited',
         'Attackers exploited Ivanti Endpoint Manager Mobile.', at(18)),
        ('Citrix NetScaler CVE-2026-7006 exploited in attacks', 'https://sw.test/netscaler-exploited',
         'Attackers exploited Citrix NetScaler ADC appliances.', at(18, 15)),
        ('Acme Widget extension exploited against more developers', 'https://sw.test/widget-more',
         'The Acme Widget extension was exploited against more developers.', at(19, 30)),
    ],
    'BleepingComputer': [
        ('Cisco ISE CVE-2026-7005 flaw disclosed', 'https://bc.test/ise-disclosed',
         'Cisco disclosed an ISE flaw.', at(15, 30)),
        ('Langflow CVE-2026-7014 exploit released', 'https://bc.test/langflow-exploit',
         'An exploit for the Langflow flaw was released.', at(20)),
    ],
    'The Hacker News': [
        ('Cisco ISE CVE-2026-7005 bug lets attackers bypass checks', 'https://thn.test/ise-bug',
         'A Cisco ISE bug lets attackers bypass checks.', at(16, 30)),
        ('Zyxel NAS CVE-2026-7017 exploited in attacks', 'https://thn.test/zyxel-nas',
         'Attackers exploited Zyxel NAS devices.', at(17, 30)),
    ],
    'The Record': [
        ('Widget store breach exploited in campaign', 'https://rec.test/widget-store',
         'A widget store breach was exploited in a campaign.', at(20, 30)),
        # no flaw and no attack named: the update's Left out row
        ('Phishing kit targets payroll staff', 'https://rec.test/payroll-phish',
         'A phishing kit stole payroll logins.', at(17, 45)),
    ],
    'Kevin Beaumont, Bluesky': [('Grafana CVE-2026-7008 exploited in the wild, attacks hitting my honeypots',
                                 'https://bsky.test/beaumont-grafana',
                                 'Grafana CVE-2026-7008 exploited in the wild, attacks hitting my honeypots', at(19, 45))],
    # the relay feed, read from its website since its Mastodon account was parked (2026-12-02):
    # an article whose headline and excerpt differ, as its Ghost feed serves them, so the
    # flaw named only in the headline must still join the card ('titled', fold_title)
    'Dark Web Informer, website': [('Threat actor claims Microsoft Exchange CVE-2026-7011 access for sale',
                                    'https://dwi.test/exchange',
                                    'A seller on a dark web forum is offering what it says is access to mail servers '
                                    'at several companies.', at(17, 10))],
    'Will Dormann, Mastodon': [('Beta Plugin backdoor still exploited in attacks this week',
                                'https://masto.test/dormann-beta',
                                'Beta Plugin backdoor still exploited in attacks this week', at(18, 40))],
}

# an X researcher drop that morning: no outlet covers Langflow until the afternoon
MORNING_X = {'MSNightmare2000': [('1990000000000000001', 'Dropping a PoC for Langflow CVE-2026-7014 soon', at(9, 10))]}
AFTERNOON_X = {'MSNightmare2000': [('1990000000000000002', 'Microsoft Exchange CVE-2026-7011 still unpatched for many',
                                    at(18, 5))]}

BEFORE = FeedSet(BEFORE_ROWS, KEV_BEFORE)
MORNING = FeedSet(MORNING_ROWS, KEV_MORNING, MORNING_X)
# the afternoon's fetch: the feeds still list the morning's items, plus the new ones
AFTERNOON = MORNING.plus(AFTERNOON_ROWS, kev=KEV_AFTERNOON, x=AFTERNOON_X,
                         x_via='nitter.five.test, checked against nitter.six.test')
AFTERNOON_LINKS = links_of(AFTERNOON_ROWS, {'x': [(t, 'https://x.com/MSNightmare2000/status/%s' % g, '', w)
                                                  for g, t, w in AFTERNOON_X['MSNightmare2000']]})
MORNING_LINKS = links_of(MORNING_ROWS)

# the single first run the baseline in fixtures/first-run/ was captured from
FIRST_RUN = FeedSet(MORNING_ROWS, KEV_MORNING)


# --------------------------------------------------------------- a stand-in model

ITEM_RE = re.compile(r'<item n="(\d+)">\n(.*?)\n</item>', re.S)
MISQUOTE = 'words that are not in it'   # Model(misquote=...)'s quote, in no item's text


def offered(prompt):
    """[(number, source line, headline or post text, whole block)] from a prompt."""
    out = []
    for n, body in ITEM_RE.findall(prompt):
        lines = body.split('\n')
        head = next((ln[len('Headline: '):] for ln in lines if ln.startswith('Headline: ')), '')
        post = next((ln[len('Post: '):] for ln in lines if ln.startswith('Post: ')), '')
        out.append((int(n), lines[0], head or post, body))
    return out


class Model(object):
    """Answers every kind of call from what it is offered, and records each call.

    groups: term lists; each proposes the offered items whose text holds every term (two
    or more), with those terms. extra_groups: (title fragments, terms) proposals made as
    given, for a proposal the term rule would never make. checks: every item 'attack',
    quoting its headline; misquote: text fragments, and an item whose headline or post
    holds one is quoted with words not in it, so the quote check drops its verdict. A
    card summary: one sentence per offered news item, its headline, up to two. The week
    in brief: item 1's headline. fail: {kind: function of the prompt that returns an
    exception to raise, or None}, kinds 'groups', 'checks', 'summary', 'brief'. Usage
    counts only calls that answered."""

    def __init__(self, groups=(['Acme Widget'], ['Gamma Portal'], ['Beta Plugin'], ['Delta crew']), extra_groups=(),
                 fail=None, misquote=()):
        self.groups, self.extra_groups, self.fail = [list(g) for g in groups], list(extra_groups), dict(fail or {})
        self.misquote = list(misquote)
        self.calls = []
        self.usage = {'calls': 0, 'input': 0, 'output': 0, 'by_model': {}}

    def kind(self, prompt, kw):
        f = kw.get('field')
        if f == 'groups':
            return 'groups'
        if f == 'checks':
            return 'checks'
        if prompt.startswith(summary.BRIEF_ASK):
            return 'brief'
        return 'summary'

    def __call__(self, prompt, max_tokens, **kw):
        k = self.kind(prompt, kw)
        self.calls.append((k, prompt))
        why = self.fail.get(k)
        err = why(prompt) if callable(why) else why
        if err is not None:
            raise err
        items = offered(prompt)
        if k == 'groups':
            out = []
            for terms in self.groups:
                hit = [n for n, _, _, body in items if all(t.lower() in body.lower() for t in terms)]
                if len(hit) >= 2:
                    out.append({'items': hit, 'terms': terms})
            for frags, terms in self.extra_groups:
                hit = [n for n, _, text, _ in items if any(f in text for f in frags)]
                if len(hit) >= 2:
                    out.append({'items': hit, 'terms': terms})
            ans = out
        elif k == 'checks':
            ans = [{'item': n, 'verdict': 'attack', 'quote': MISQUOTE if any(f in text for f in self.misquote) else text,
                    'why': 'Reports attacks.'} for n, src, text, _ in items if text]
        elif k == 'brief':
            ans = [{'text': items[0][2], 'source': items[0][0]}] if items else []
        else:
            news = [(n, text) for n, src, text, body in items if 'Headline: ' in body][:2]
            ans = [{'text': text, 'source': n} for n, text in news]
        m = self.usage['by_model'].setdefault('gemini-test', dict.fromkeys(summary.USAGE_FIELDS, 0))
        m['calls'] += 1
        self.usage['calls'] += 1
        return ans

    def of(self, kind):
        return [p for k, p in self.calls if k == kind]


def draft_error(msg='Gemini API error 503', fatal=False):
    return summary.DraftError(msg, fatal=fatal)


# ------------------------------------------------------------------- the sandbox

class Sandbox(object):
    """A temp state/ and digests/ pair with the digest pointed at it, and patches undone
    on exit. patch() reads the attribute first, so a stub never creates a function that
    does not exist yet: the read fails instead, for that check alone."""

    def __init__(self, env=None):
        self.root = tempfile.mkdtemp(prefix='afternoon-')
        self._saved = []
        self._env = None
        self.env = dict(env or {})
        self.fetched = []         # every URL fetch() was asked for, in order
        self.x_reads = []         # (handle, run time) for every X feed read
        self.out = []             # each run's printed output

    def __enter__(self):
        self._env = dict(os.environ)
        self.patch(d, 'STATE', os.path.join(self.root, 'state', 'seen.json'))
        self.patch(d, 'OUTDIR', os.path.join(self.root, 'digests'))
        self.patch(d, 'utcnow', lambda: T_FIRST)
        self.patch(d, 'fetch', lambda url, timeout=25, **kw: _no_network(url))
        self.patch(d, 'load_x', d.load_x)
        self.patch(d, 'fetch_page', d.fetch_page)
        self.patch(d.lookups, 'get_json', d.lookups.get_json)
        self.patch(d, 'code_version', lambda: 'abc1234')
        # the problem note goes to the sandbox, never the real Desktop (PR 1's review fixes)
        self.patch(d, 'PROBLEM_FILE', os.path.join(self.root, 'Desktop', 'Bugatu run problem.txt'))
        self.patch(summary, 'make_drafter', lambda: (None, 'no GEMINI_API_KEY set'))
        self.patch(issue, 'LOCAL', None)
        self.patch(issue, 'PUBLISHED', {})
        self.patch(sys, 'argv', ['digest.py'])
        for k, v in self.env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        return self

    def __exit__(self, *exc):
        for obj, name, old in reversed(self._saved):
            setattr(obj, name, old)
        os.environ.clear()
        os.environ.update(self._env)
        del d.RUN_USAGE[:]
        shutil.rmtree(self.root, ignore_errors=True)
        return False

    def patch(self, obj, name, value):
        old = getattr(obj, name)
        self._saved.append((obj, name, old))
        setattr(obj, name, value)
        return old

    # --- running

    def feed(self, feeds, when):
        """Point fetch() and the X reader at a FeedSet for a run at when."""
        def fetch(url, timeout=25, **kw):
            self.fetched.append(url)
            if url == FEED_URL['CISA KEV']:
                if 'CISA KEV' in feeds.fail:
                    raise OSError('HTTP Error 503: Service Unavailable')
                return feeds.kev
            for name, rows in feeds.rows.items():
                if FEED_URL.get(name) == url:
                    if name in feeds.fail:
                        raise OSError('HTTP Error 503: Service Unavailable')
                    return rss(rows)
            for name in feeds.fail:
                if FEED_URL.get(name) == url:
                    raise OSError('HTTP Error 503: Service Unavailable')
            return EMPTY_RSS

        def load_x(feed, instances, index):
            self.x_reads.append((feed['handle'], when))
            posts = feeds.x.get(feed['handle']) or [('1', 'an old post', OLD_X)]
            items = d.parse_nitter(nitter_rss(feed['handle'], posts, 'nitter.one.test'), feed, 'nitter.one.test')
            for p in items:
                p['agreed'] = True
            return items, None, feeds.x_via
        d.fetch = fetch
        d.load_x = load_x

    def run(self, argv=(), when=T_FIRST, feeds=None, model=None, quiet=True):
        """main() with argv at when, fetching feeds; returns its exit code. The X reader
        and fetch() stay patched only through this sandbox."""
        d.utcnow = lambda: when
        self.feed(feeds or FeedSet(), when)
        summary.make_drafter = (lambda: (model, None)) if model is not None else (
            lambda: (None, 'no GEMINI_API_KEY set'))
        sys.argv = ['digest.py'] + list(argv)
        buf = io.StringIO()
        real = sys.stdout
        sys.stdout = buf
        try:
            return d.main()
        finally:
            sys.stdout = real
            self.out.append(buf.getvalue())

    def output(self):
        return '\n'.join(self.out)

    # --- paths and reads

    def path(self, *parts):
        return os.path.join(self.root, *parts)

    @property
    def state_dir(self):
        return self.path('state')

    @property
    def digests(self):
        return self.path('digests')

    def issue_path(self, day=DAY):
        return self.path('state', 'issues', '%s.json' % day)

    def page_path(self, day=DAY):
        return self.path('digests', '%s.html' % day)

    def left_out_path(self, day=DAY):
        return self.path('digests', issue.left_out_name(day))

    def issue(self, day=DAY):
        with io.open(self.issue_path(day), encoding='utf-8') as f:
            return json.load(f)

    def page(self, day=DAY):
        with io.open(self.page_path(day), encoding='utf-8') as f:
            return f.read()

    def read(self, *parts):
        with io.open(self.path(*parts), encoding='utf-8') as f:
            return f.read()

    def state(self):
        with io.open(d.STATE, encoding='utf-8') as f:
            return json.load(f)

    def write_state(self, st):
        with io.open(d.STATE, 'w', encoding='utf-8') as f:
            json.dump(st, f, indent=2, ensure_ascii=False)

    def stories(self):
        with io.open(d.stories_path(), encoding='utf-8') as f:
            return json.load(f)

    def ledger(self):
        if not os.path.exists(d.usage_path()):
            return []
        with io.open(d.usage_path(), encoding='utf-8') as f:
            return [json.loads(ln) for ln in f.read().splitlines() if ln.strip()]

    def pending_path(self):
        return self.path('state', 'runs-pending.jsonl')

    def pending(self):
        p = self.pending_path()
        if not os.path.exists(p):
            return []
        with io.open(p, encoding='utf-8') as f:
            return [json.loads(ln) for ln in f.read().splitlines() if ln.strip()]

    def lock_path(self):
        return self.path('state', 'run.lock')

    def journal_path(self):
        return self.path('state', 'commit.journal.json')

    def backups(self):
        b = self.path('state', 'backups')
        return sorted(os.listdir(b)) if os.path.isdir(b) else []

    def hashes(self, protected_only=False):
        """{relative path: sha256} of every file under state/ and digests/, leaving out the
        lookup cache, the backups and the three run-control files (plan section 5.4), so
        usage.jsonl counts. protected_only: only the files plan section 5.4 protects, the
        saved issues, every page under digests/, stories.json and seen.json; usage.jsonl
        may gain a line for calls a failed run already paid for."""
        keep = (lambda k: k.startswith('digests/') or k.startswith('state/issues/')
                or k in ('state/stories.json', 'state/seen.json')) if protected_only else (lambda k: True)
        out = {}
        for top in ('state', 'digests'):
            base = self.path(top)
            for dirpath, dirs, files in os.walk(base):
                rel = os.path.relpath(dirpath, self.root).replace(os.sep, '/')
                if rel.startswith('state/lookups') or rel.startswith('state/backups'):
                    continue
                for n in files:
                    if n in ('runs-pending.jsonl', 'run.lock', 'commit.journal.json'):
                        continue
                    p = os.path.join(dirpath, n)
                    k = '%s/%s' % (rel, n)
                    if keep(k):
                        with open(p, 'rb') as f:
                            out[k] = hashlib.sha256(f.read()).hexdigest()
        return out

    def write_lock(self, started, run_at, pid=None, kind='first'):
        """A run.lock as plan section 5.3 describes it: the process id, the start time and
        the kind of run. The plan does not say which clock ages it, so both agree: the
        start time in the file is that far before run_at (the pinned clock the next run
        sees), and the file's mtime is the same age before the real clock."""
        os.makedirs(self.state_dir, exist_ok=True)
        with io.open(self.lock_path(), 'w', encoding='utf-8') as f:
            json.dump({'pid': os.getpid() if pid is None else pid, 'at': iso(started), 'started': iso(started),
                       'kind': kind}, f)
        ts = time.time() - (run_at - started).total_seconds()
        os.utime(self.lock_path(), (ts, ts))


def all_runs_text(sb):
    """Every run log entry the sandbox holds, in seen.json and in runs-pending.jsonl, as JSON text."""
    runs = []
    if os.path.exists(d.STATE):
        runs += sb.state().get('runs', [])
    runs += sb.pending()
    return json.dumps(runs, ensure_ascii=False)


# ------------------------------------------------------------------- the scenario

def morning(sb, model=None, before=True, feeds=MORNING):
    """The day before's run and the first edition, with today's code. Returns the first edition."""
    if before:
        rc = sb.run(when=T_BEFORE, feeds=BEFORE, model=model)
        if rc != 0:
            raise RuntimeError('the day before\'s run returned %r' % rc)
    rc = sb.run(when=T_FIRST, feeds=feeds, model=model)
    if rc != 0:
        raise RuntimeError('the first edition\'s run returned %r' % rc)
    return sb.issue()


def main_args(**over):
    """main()'s arguments with their defaults, for run_update's args."""
    a = dict(all=False, days=7, triage_list=False, watchlist=False, no_save=False, no_summary=False, rerender=False,
             profile=None, no_lookups=False, priority=None, replay=None, update_queue=False, leads=None, urls=False)
    a.update(over)
    return argparse.Namespace(**a)


def fetch_like_main(sb, when, feeds, all_items=False):
    """main()'s fetch, as it stands before the same-day guard: every feed read, health
    noted in the loaded state, the window applied, keys set, repeats dropped, the KEV
    window kept and the seen links left out. Returns the dict run_update's 'fetched'
    stands for here: items (new, unseen), kev_items, catalog, health, errors, nfeeds,
    state (the loaded seen.json, its feed notes updated), release (the KEV catalog
    file's release time and version, for the run log's kev_release) and x_index (the X
    feeds' places, for its x_feeds), the last two as daily_run gathers them."""
    sb.feed(feeds, when)
    feeds_list, instances = FEEDS_JSON['feeds'], FEEDS_JSON.get('nitter_instances', [])
    state = d.load_state()
    seen = set(state.get('seen_urls', []))
    catalog, release = {}, {}
    x_index = {f['id']: n for n, f in enumerate(f for f in feeds_list if f.get('platform') == 'X')}
    loaded = [d.load_feed_via(f, when, catalog, instances, x_index.get(f['id'], 0), release) for f in feeds_list]
    items, errors, health = [], {}, []
    for f, (its, err, via) in zip(feeds_list, loaded):
        if err:
            errors[f['name']] = err
        health.append(d.note_feed(state, f, its, err, when, via))
        items.extend(its)
    cutoff = when - timedelta(days=7)
    items = [i for i in items if i['published'] is None or i['published'] >= cutoff]
    for i in items:
        i['key'] = d.normalize_url(i['link'])
    items = d.drop_repeats(items)
    kev_items = [i for i in items if i.get('kev')]
    if not all_items:
        items = [i for i in items if i['key'] not in seen]
    for h in health:
        h['new'] = sum(1 for i in items if i['source_id'] == h['id'])
    return {'items': items, 'kev_items': kev_items, 'catalog': catalog, 'health': health, 'errors': errors,
            'nfeeds': len(feeds_list), 'state': state, 'release': release, 'x_index': x_index}


def update(sb, when=T_UPDATE, feeds=AFTERNOON, model=None, models=True, keys=None, profile=None, quiet=True):
    """The afternoon update through digest.run_update, called the way plan section 3 says
    main() will call it after fetching: run_update(old, new_items, fetched, args, keys,
    profile, now). old is the day's saved issue; fetched is fetch_like_main's dict; args
    are main()'s arguments with --no-summary set when models is False.

    The plan names run_update's arguments but not what 'fetched' holds or what it
    returns; this is the only place the checks assume them, and PR 2's run_update reads
    them as fetch_like_main gives them. It returns run_update's exit code: 0, or 1 when
    the update stopped and wrote nothing."""
    run_update = d.run_update
    d.utcnow = lambda: when
    summary.make_drafter = (lambda: (model, None)) if model is not None else (lambda: (None, 'no GEMINI_API_KEY set'))
    del d.RUN_USAGE[:]
    old = d.load_issue(when.strftime('%Y-%m-%d'))
    buf = io.StringIO()
    real = sys.stdout
    sys.stdout = buf
    try:
        fetched = fetch_like_main(sb, when, feeds)
        return run_update(old, fetched['items'], fetched, main_args(no_summary=not models), keys or KEYS,
                          profile or PROFILE, when)
    finally:
        sys.stdout = real
        sb.out.append(buf.getvalue())


# ------------------------------------------------------------ reading an issue

def all_cards(data):
    return [(ln['name'], c) for ln in data['lanes'] for c in ln['cards']]


def all_rows(data):
    """(lane name, row) for every single-item row, unlinked row and roll-up row."""
    return [(ln['name'], r) for ln in data['lanes'] for r in ln['compact'] + ln.get('rollups', [])]


def card_with(data, link):
    """(lane name, card) holding the headline link, or (None, None)."""
    for lane, c in all_cards(data):
        if any(r['link'] == link for r in c['items']):
            return lane, c
    return None, None


def row_with(data, link):
    for lane, r in all_rows(data):
        if r['link'] == link:
            return lane, r
    return None, None


def headline(data, link):
    """The headline row (on a card or a row of its own) with this link, or None."""
    for _, c in all_cards(data):
        for r in c['items']:
            if r['link'] == link:
                return r
    return row_with(data, link)[1]


def lane_of_story(data, sid):
    for ln in data['lanes']:
        if any(c['id'] == sid for c in ln['cards']) or any(r.get('story') == sid for r in ln['compact']):
            return ln['name']
    return None


def holder_of_story(data, sid):
    """The card or row of a story id, or None."""
    for _, c in all_cards(data):
        if c['id'] == sid:
            return c
    for _, r in all_rows(data):
        if r.get('story') == sid:
            return r
    return None


def places(data):
    """{(source, link): [holder, ...]} for every headline, row, post and Left out row."""
    out = {}

    def put(r, where):
        out.setdefault((r['source'], r['link']), []).append(where)
    for ln in data['lanes']:
        for c in ln['cards']:
            for r in c['items']:
                put(r, ('card', c['id']))
            for p in c.get('social') or []:
                put(p, ('card posts', c['id']))
        for r in ln['compact']:
            put(r, ('rows', ln['name']))
        for r in ln.get('rollups', []):
            put(r, ('roll-ups', ln['name']))
    for p in data.get('social', []):
        put(p, ('panel', ''))
    for p in data.get('social_left_out', []):
        put(p, ('posts left out', ''))
    for g in data.get('left_out', []):
        for r in g['items']:
            put(r, ('left out', g['reason']))
    return out


def summary_of(data, link):
    _, c = card_with(data, link)
    return (c or {}).get('summary')


def invest_rows(data):
    p = data.get('priority') or {}
    return [r for r in p.get('stories', []) + p.get('items', []) if r.get('outcome') == priority.INVESTIGATE]


def whole_day_inputs(morning_issue, fetched_items, kev_items, catalog):
    """The morning's saved inputs with the afternoon's new items added: what plan section
    1.4 says one run covering the whole day would have read, for checks that compare."""
    inp = json.loads(json.dumps(morning_issue['inputs']))
    have = {(i['source_id'], i['key']) for i in inp['items']}
    inp['items'] += [d.item_json(i) for i in fetched_items if (i['source_id'], i['key']) not in have]
    inp['kev_items'] = [d.item_json(i) for i in kev_items]
    inp['catalog'] = dict(inp['catalog'], **{c: catalog[c] for c in d.input_cves(
        [d.item_back(i) for i in inp['items']], [d.item_back(i) for i in inp['kev_items']], inp['prior'])
        if c in catalog})
    return inp


def same_time(value, t):
    """True when value names the instant t: an ISO time ('2026-11-18T22:02:00+00:00', or
    with a Z), or the issue's '2026-11-18 22:02 UTC'. The plan gives the new time fields
    no format, so the checks accept any of these."""
    if not isinstance(value, str):
        return False
    v = value.strip()
    try:
        return datetime.strptime(v, '%Y-%m-%d %H:%M UTC').replace(tzinfo=timezone.utc) == t
    except ValueError:
        pass
    try:
        p = datetime.fromisoformat(v.replace('Z', '+00:00'))
    except ValueError:
        return False
    return (p if p.tzinfo else p.replace(tzinfo=timezone.utc)) == t


def text_of(x):
    return json.dumps(x, ensure_ascii=False, sort_keys=True)


def latest_run(sb):
    runs = sb.state().get('runs', []) if os.path.exists(d.STATE) else []
    return runs[-1] if runs else {}


def seen_urls(sb):
    return set(sb.state().get('seen_urls', [])) if os.path.exists(d.STATE) else set()


def moved_marks(data):
    """Every 'moved' mark the issue carries: on cards, rows, headlines, posts and KEV
    panel rows (a KEV entry whose card no longer shows it, since the PR 2 review)."""
    out = []
    for ln in data.get('lanes', []):
        for c in ln['cards']:
            out += [c['moved']] if c.get('moved') else []
            out += [r['moved'] for r in c['items'] if r.get('moved')]
            out += [p['moved'] for p in c.get('social') or [] if p.get('moved')]
        out += [r['moved'] for r in ln['compact'] + ln.get('rollups', []) if r.get('moved')]
    out += [p['moved'] for p in data.get('social', []) if p.get('moved')]
    out += [r['moved'] for r in data.get('kev', []) if r.get('moved')]
    return out


def find_moves(data, link=None, story=None):
    return [m for m in data.get('moves') or []
            if (link and d.normalize_url(m.get('link') or '') == d.normalize_url(link))
            or (story and m.get('story') == story)]


def files_under(root):
    """{relative path: bytes} of every file under root."""
    out = {}
    for dirpath, _, files in os.walk(root):
        for n in files:
            p = os.path.join(dirpath, n)
            with open(p, 'rb') as f:
                out[os.path.relpath(p, root).replace(os.sep, '/')] = f.read()
    return out


class Forced(RuntimeError):
    """A failure a check forces at one point of the update."""


class ForcedIO(OSError):
    """A forced failure of a file copy."""


class Stopped(BaseException):
    """A run stopped from outside (a crash, a power loss or the 15-minute cap): not an
    error any handler is meant to catch."""


def raiser(exc):
    def f(*a, **k):
        raise exc
    return f


def make_analysis(root):
    """A private analysis folder with research on file for Citrix NetScaler
    (CVE-2026-7006), captured the day before, and a report not yet published, so the
    desk lists the story under Behind the coverage in Research on file and the pages carry the
    unpublished report chip."""
    aa = os.path.join(root, 'research-outputs')
    rdir = os.path.join(aa, research.RESEARCH_DIR)
    os.makedirs(rdir)
    with io.open(os.path.join(rdir, 'CVE-2026-7006_Citrix-NetScaler_assisted-research.md'), 'w', encoding='utf-8',
                 newline='') as f:
        f.write('# Research: CVE-2026-7006\n\nSource 1: https://vendor.test/netscaler\n\n'
                '**Analysis date:** 2026-11-17  \n')
    rep = os.path.join(aa, research.REPORTS_DIR)
    os.makedirs(rep)
    with io.open(os.path.join(rep, 'CVE-2026-7006_Citrix-NetScaler_assisted-report.md'), 'w', encoding='utf-8',
                 newline='') as f:
        f.write('# CVE-2026-7006: Citrix NetScaler flaw\n\n- **Exploitation Status:** Suspected\n'
                '- **Zero-Day:** No\n\n## Root Cause\n\nA flaw.\n\n## Sources\n\n- [Vendor](https://vendor.test/a)\n\n'
                '<!-- About this report\n**Report date:** 2026-11-17\n**Skill version:** cve-assisted-reports '
                '2026-11-10.5\n**Research:** CVE-2026-7006_Citrix-NetScaler_assisted-research.md, sources captured '
                '2026-11-17\n-->\n')
    return aa


PUBLISHED_INDEX = ('| CVE | Report | Exploitation Status | Zero-Day | Report date | Last updated |\n'
                   '|---|---|---|---|---|---|\n'
                   '| CVE-2026-7005 | [Cisco ISE check bypass](reports/CVE-2026-7005_Cisco-ISE_assisted-report.md) '
                   '| No Known | No | 2026-11-18 | 2026-11-18 |\n')
PUBLISHED_MD = ('# CVE-2026-7005: Cisco ISE check bypass\n\n- **Exploitation Status:** No Known\n- **Zero-Day:** No\n\n'
                '## Root Cause\n\nA flaw.\n\n## Sources\n\n- [Vendor](https://vendor.test/ise)\n')


def publish_ise_report(sb):
    """A published report for Cisco ISE (CVE-2026-7005), a story first seen in the
    update: the cve-reports clone is stood in for, as test_research.py does."""
    sb.patch(published, 'load', lambda repo=None, log=None: published.parse_index(PUBLISHED_INDEX))
    sb.patch(published, 'report_text', lambda repo, path: PUBLISHED_MD)


# --------------------------------------------------------------- HTML helpers

def _enclosing(html, pos, tag):
    """The innermost <tag>...</tag> element around pos, by nesting, or ''."""
    pat = re.compile(r'<(/?)%s(?=[\s>])[^>]*>' % tag)
    stack = []
    for m in pat.finditer(html):
        if m.start() > pos:
            break
        if m.group(1):
            if stack:
                stack.pop()
        else:
            stack.append(m.start())
    if not stack:
        return ''
    depth = 0
    for m in pat.finditer(html, stack[-1]):
        depth += -1 if m.group(1) else 1
        if depth == 0:
            return html[stack[-1]:m.end()] if m.end() > pos else ''
    return ''


def element_with(html, text, tag='li', having=None):
    """The innermost <tag ...>...</tag> holding text (and having, when given), or ''.
    A link: the headline or post row that links it (its source line has class "src"),
    not a summary sentence that cites it."""
    if text.startswith('http'):
        text, having = 'href="%s"' % html_mod.escape(text), having or 'class="src"'
    i = html.find(text)
    while i >= 0:
        el = _enclosing(html, i, tag)
        if el and (having is None or having in el):
            return el
        i = html.find(text, i + 1)
    return ''


def card_html(html, sid):
    i = html.find('<article class="card" id="%s">' % html_mod.escape(sid))
    if i < 0:
        return ''
    return html[i:html.find('</article>', i) + len('</article>')]


def section_html(html, marker):
    i = html.find(marker)
    if i < 0:
        return ''
    return html[i:html.find('</section>', i)]


def footer_html(html):
    i = html.find('<footer>')
    return html[i:html.find('</footer>', i)] if i >= 0 else ''


def strip_style(html):
    return re.sub(r'<style>.*?</style>', '<style></style>', html, flags=re.S)


# ----------------------------------------------------------- the first-run baseline

def first_run(sb):
    """The first edition the baseline was captured from: a fresh state folder, the
    morning's feeds without the X posts, no model key, at 9:00 AM ET on 2026-11-18."""
    rc = sb.run(when=T_FIRST, feeds=FIRST_RUN)
    if rc != 0:
        raise RuntimeError('the first run returned %r' % rc)


def capture_first_run(dest=FIXTURES):
    """Write fixtures/first-run/issue.json and daily.html from today's code. Run only when
    the baseline must be captured again (plan 12.2: any rule change merged before PR 1 or
    PR 3 makes it stale)."""
    with Sandbox() as sb:
        first_run(sb)
        os.makedirs(dest, exist_ok=True)
        shutil.copyfile(sb.issue_path(), os.path.join(dest, 'issue.json'))
        shutil.copyfile(sb.page_path(), os.path.join(dest, 'daily.html'))


# ----------------------------------------------------------------- the runner

class SetupError(Exception):
    """The arrange half of a check failed: today's code or the fixtures, not the build."""


class Missing(AssertionError):
    """An assertion on behavior the afternoon update adds."""


def need(ok, what, detail=None):
    if not ok:
        raise Missing(what if detail is None else '%s (got %s)' % (what, short(detail)))


def short(x, n=260):
    s = x if isinstance(x, str) else repr(x)
    return s if len(s) <= n else s[:n] + '...'


@contextlib.contextmanager
def arrange():
    """Wraps the arrange half: anything raised here is a SETUP ERROR, never the build's failure."""
    try:
        yield
    except (SetupError, KeyboardInterrupt):
        raise
    except BaseException as e:
        raise SetupError('%s: %s' % (type(e).__name__, short(str(e))))


def pre(ok, what, detail=None):
    """A precondition on today's code's output: a SETUP ERROR when it does not hold."""
    if not ok:
        raise SetupError(what if detail is None else '%s (got %s)' % (what, short(detail)))


class Suite(object):
    """One PASS or FAIL line per check, in the house style of test_digest.py, each check
    on its own: anything a check raises is reported on its line and the next one runs."""

    def __init__(self, title):
        self.title = title
        self.cases = []

    def case(self, name, criteria):
        def deco(fn):
            self.cases.append((name, criteria, fn))
            return fn
        return deco

    def run(self, only=None):
        failures, setup = [], []
        for name, criteria, fn in self.cases:
            if only and only not in name:
                continue
            argv, stdout, env = list(sys.argv), sys.stdout, dict(os.environ)
            try:
                fn()
                print('PASS  ' + name)
            except SetupError as e:
                print('FAIL  %s  [SETUP ERROR: %s]' % (name, e))
                failures.append(name)
                setup.append(name)
            except KeyboardInterrupt:
                raise
            except BaseException as e:
                where = ''
                tb = traceback.extract_tb(e.__traceback__)
                if tb and not isinstance(e, Missing):
                    f = tb[-1]
                    where = ' at %s:%d' % (os.path.basename(f.filename), f.lineno)
                print('FAIL  %s  [%s: %s%s]' % (name, type(e).__name__, short(str(e)), where))
                failures.append(name)
            finally:
                sys.argv, sys.stdout = argv, stdout
                os.environ.clear()
                os.environ.update(env)
                del d.RUN_USAGE[:]
        n = len([c for c in self.cases if not only or only in c[0]])
        print()
        print('%s: %d checks, %d failed, %d passed%s' % (
            self.title, n, len(failures), n - len(failures),
            ', %d of the failures in setup' % len(setup) if setup else ''))
        print('%d failed' % len(failures) if failures else 'all checks passed')
        return 1 if failures else 0
