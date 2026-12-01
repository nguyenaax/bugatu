# -*- coding: utf-8 -*-
"""Shared fixtures for the names build's checks (names_p1_checks.py to names_p8_checks.py).

Not a suite of its own. The check files are named outside .github/run_tests.py's
test_*.py pattern on purpose: they fail until the names build lands (step 3 of spec,
plan, failing tests, code), and a failing suite would turn the GitHub Tests check red.
Each pull request renames its own file to test_names_p<N>.py when its code lands, and
says in the PR which checks it had to adjust and why.

The checks follow the names build's spec (approved 2026-11-25), section 4, criteria S1.1
to S6.12, and its plan's steps P0 to P8. Only the steps whose code has landed ship with
their checks.

Built on afternoon_harness (its sandbox, feeds, stand-in model, clock and runner), so the
two builds' checks read the same way. What this file adds:

  * fixture keys: keys.json with named_flaws as objects (the 15 classics converted, and
    Shai-Hulud, Shai-Hulud 2.0 with variant Sha1-Hulud, Citrix Bleed with CVE-2023-4966,
    Citrix Bleed 2, Terrapin with case: exact, PHP2Shell, Fragnesia and Silent Train as
    an attack), and a sandbox that hands any keys to main() through a temp scripts
    folder;
  * two fixed priors holding the PHP2Shell and Linux Kernel stories: one live on the
    harness day (2026-11-18), one idle for more than STORY_IDLE_DAYS;
  * one names day of feeds: a name learned at 9 AM, another at the 5 PM update;
  * the wrappers below, the only places the checks assume a new function's name or
    signature. If a PR builds one differently, change it here, once.

Today's code reads named_flaws as plain strings and crashes on an object entry
('dict' object has no attribute 'lower', inside named_in). The wrappers catch that one
crash and run the call again with the list flattened to plain names (variants
included), so each check still fails on its own assertion, showing what today's rules
do. A FAIL line saying "today's code read named_flaws as plain names" is that path. Once
P1 reads objects the fallback never runs, and P1 may delete it.

Keys used by each check: S1.1, S1.8 and S2.x read the real scripts/keys.json; every
other check uses the fixture keys built here.
"""
import contextlib, copy, io, json, os, re, shutil, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import afternoon_harness as H  # noqa: E402  (also pins the offline guards)
from afternoon_harness import (d, issue, need, pre, arrange, Missing, SetupError, Suite, U, iso, at,  # noqa: E402,F401
                               FeedSet, Model, kev_entry, kev_json, OLD_KEV,
                               DAY, DAY_BEFORE, NEXT_DAY, T_BEFORE, T_FIRST, T_UPDATE, T_FLIP_RUN, T_NEXT)
import showcase  # noqa: E402

REAL_KEYS_PATH = os.path.join(HERE, 'keys.json')
APPROVAL = os.path.join(HERE, 'fixtures', 'names', 'approval.json')
DOCS = os.path.join(os.path.dirname(HERE), 'docs')
README = os.path.join(os.path.dirname(HERE), 'README.md')


def real_keys():
    with io.open(REAL_KEYS_PATH, encoding='utf-8') as f:
        return json.load(f)


def real_source(name='digest.py'):
    with io.open(os.path.join(HERE, name), encoding='utf-8') as f:
        return f.read()


# ------------------------------------------------------------- named_flaws entries

KINDS = ('flaw', 'technique', 'attack')
FIELDS = ('name', 'kind', 'ids', 'variants', 'case', 'until', 'vendor_product', 'named_by', 'first_named',
          'source', 'checked')


def entry(name, kind='flaw', ids=(), **kw):
    """A named_flaws entry as plan P1 shapes it. checked is null only while ids is empty."""
    e = {'name': name, 'kind': kind, 'ids': list(ids), 'source': kw.pop('source', 'https://news.test/%s' %
                                                                          re.sub(r'\W+', '-', name.lower())),
         'checked': kw.pop('checked', {'date': '2026-11-25', 'how': 'page'} if ids else None)}
    e.update(kw)
    return e


CLASSIC_SOURCE = 'classic list, before 2026-11-25'
# The classics, frozen here: the 15 strings keys.json held before the names build, less the
# RegreSSHion duplicate. Never read from keys.json, which holds the whole seed after P2
# (code review, H1); the seed is told from the classics by this list, not by a source
# string P2 may not keep (H2).
CLASSIC_NAMES = ('Log4Shell', 'Citrix Bleed', 'regreSSHion', 'Spring4Shell', 'ProxyShell', 'ProxyLogon',
                 'PrintNightmare', 'Follina', 'Dirty Pipe', 'Looney Tunables', 'Terrapin', 'LeftoverLocals',
                 'Sinkclose', 'BatBadBut')


def is_classic(name):
    return name.lower() in {n.lower() for n in CLASSIC_NAMES}


def classics():
    """The classics as P1 converts them: one regreSSHion, Terrapin case: exact, no ids yet
    (P2 adds the checked ids, plan call 4)."""
    out = []
    for name in CLASSIC_NAMES:
        e = entry(name, 'flaw', (), source=CLASSIC_SOURCE, checked=None)
        if name == 'Terrapin':
            e['case'] = 'exact'
        out.append(e)
    return out


PHP_IDS = ['CVE-2026-109618', 'CVE-2026-109619']
KERNEL_CVE = 'CVE-2026-46300'
CISCO_CVE = 'CVE-2026-20127'
BROTLI_CVE = 'CVE-2026-111497'
CITRIX_BLEED_CVE = 'CVE-2023-4966'
CITRIX_BLEED_2_CVE = 'CVE-2025-5777'

FRAGNESIA = entry('Fragnesia', 'flaw', [KERNEL_CVE], vendor_product='Linux Kernel',
                  named_by='William Bowling (Zellic)', first_named='2026-05-13',
                  source='https://zellic.test/blog/fragnesia')
PHP2SHELL = entry('PHP2Shell', 'flaw', PHP_IDS, vendor_product='PHP', named_by='The Hacker News',
                  first_named='2026-10-27', source='https://thn.test/php2shell')
SILENT_TRAIN = entry('Silent Train', 'attack', [CISCO_CVE], named_by='Lumen Black Lotus Labs',
                     first_named='2026-10-28', source='https://lumen.test/silent-train')
CITRIX_BLEED = entry('Citrix Bleed', 'flaw', [CITRIX_BLEED_CVE], vendor_product='Citrix NetScaler')
CITRIX_BLEED_2 = entry('Citrix Bleed 2', 'flaw', [CITRIX_BLEED_2_CVE], vendor_product='Citrix NetScaler')
SHAI_HULUD = entry('Shai-Hulud', 'attack', [])
SHAI_HULUD_2 = entry('Shai-Hulud 2.0', 'attack', [], variants=['Sha1-Hulud'])
# Python2Shell is no variant: the source check of 2026-11-25 found it printed nowhere, and the
# approval round dropped it (spec S6.1 and B2 edited to match)
NODE2SHELL = entry('Node2Shell', 'flaw', [BROTLI_CVE], variants=['HTTP2Shell', 'Broccoli2Shell'],
                   vendor_product='Google Brotli')

FIXTURE_ENTRIES = [SHAI_HULUD, SHAI_HULUD_2, PHP2SHELL, FRAGNESIA, SILENT_TRAIN, CITRIX_BLEED_2]


def names_keys(extra=(), drop=(), only=None):
    """keys.json with named_flaws as objects: the classics (Citrix Bleed given its id) and
    the fixture entries, plus extra, minus the names in drop. only: these entries alone.
    Every other part of keys.json is the real one; named_flaws never is. A later entry
    with the same name (any case) replaces an earlier one, so extra wins over the fixture."""
    k = copy.deepcopy(real_keys())
    gone = {n.lower() for n in drop}
    if only is not None:
        entries = [copy.deepcopy(e) for e in only if e['name'].lower() not in gone]
    else:
        base = [CITRIX_BLEED if e['name'] == 'Citrix Bleed' else e for e in classics()] + FIXTURE_ENTRIES
        # drop takes names out of the base only, never out of extra: drop=['X'] with an
        # extra X replaces it (before this fix both went, so the replacement never ran)
        entries = copy.deepcopy([e for e in base if e['name'].lower() not in gone] + list(extra))
    by = {}
    for e in entries:
        by.pop(e['name'].lower(), None)
        by[e['name'].lower()] = e
    k['named_flaws'] = list(by.values())
    return k


def flat(keys):
    """The same keys with named_flaws as today's plain strings: names and variants."""
    k = copy.deepcopy(keys)
    out = []
    for e in k['named_flaws']:
        if isinstance(e, dict):
            out += [e['name']] + list(e.get('variants') or [])
        else:
            out.append(e)
    k['named_flaws'] = out
    return k


LEGACY = "today's code read named_flaws as plain names"


def _shape_crash(e):
    """Is this today's named_in crashing on an object entry?"""
    if not isinstance(e, AttributeError) or "'dict' object has no attribute" not in str(e):
        return False
    frames, tb = [], e.__traceback__
    while tb:
        frames.append(tb.tb_frame.f_code.co_name)
        tb = tb.tb_next
    return 'named_in' in frames and frames[-1] in ('named_in', '<setcomp>', '<genexpr>', '<listcomp>')


def with_keys(fn, keys, *a, **kw):
    """fn(..., keys) with the object-shaped keys; on today's shape crash, again with flat
    keys. Returns (result, legacy) where legacy says the fallback ran."""
    try:
        return fn(*a, keys=keys, **kw), False
    except AttributeError as e:
        if not _shape_crash(e):
            raise
    return fn(*a, keys=flat(keys), **kw), True


def reads_objects():
    """Does today's code read object entries? (False on master.)"""
    try:
        d.named_in({'title': 'Terrapin', 'summary': ''}, names_keys())
        return True
    except AttributeError as e:
        if _shape_crash(e):
            return False
        raise


def run_keys(keys):
    """The keys a sandbox run hands main(): objects once P1 reads them, flat before."""
    return keys if reads_objects() else flat(keys)


def tag(legacy):
    return ' [%s]' % LEGACY if legacy else ''


@contextlib.contextmanager
def offline_paths():
    """digest's state, pages and root pointed at an empty temp folder for a call made
    outside a sandbox (link, item_keys, starting_register), so code that comes to read
    state/ (load_names' fallback to stories.json, say) never reads or writes the live one
    (security review, L3)."""
    root = tempfile.mkdtemp(prefix='names-offline-')
    saved = [(n, getattr(d, n)) for n in ('STATE', 'OUTDIR', 'ROOT')]
    d.STATE, d.OUTDIR, d.ROOT = (os.path.join(root, 'state', 'seen.json'), os.path.join(root, 'digests'), root)
    try:
        yield root
    finally:
        for n, v in saved:
            setattr(d, n, v)
        shutil.rmtree(root, ignore_errors=True)


def keys_of(item, keys):
    """(the item's keys, legacy) through digest.item_keys."""
    with offline_paths():
        return with_keys(lambda it, keys: d.item_keys(it, keys), keys, item)


def names_of(item, keys):
    """(the name keys only, legacy)."""
    ks, legacy = keys_of(item, keys)
    return [k for k in ks if d.key_kind(k, flat(keys) if legacy else keys) == 'name'], legacy


def link(items, keys, prior=None, now=None):
    """((stories, unkeyed, left_out), legacy) through digest.link_stories."""
    with offline_paths():
        return with_keys(lambda its, keys, prior, now: d.link_stories(its, keys, prior, now), keys, items,
                         prior=copy.deepcopy(prior or {}), now=now or T_FIRST)


def story_with(stories, key):
    """The one story holding key (any case), or None; a Missing when two stories hold it,
    since a key belongs to one story and a duplicate must not hide (code review, L4)."""
    hit = [s for s in stories if key.lower() in [k.lower() for k in s['keys']]]
    need(len(hit) <= 1, 'one story holds %s' % key, [s['id'] for s in hit])
    return hit[0] if hit else None


def story_ids(*ids):
    """Sorted story ids, every one of which must exist: a missing story is a Missing, never
    a TypeError from sorting None (code review, nit)."""
    need(all(ids), 'every story the item should sit on exists', ids)
    return sorted(ids)


def homes(stories, link_):
    """Sorted ids of the stories an item (by link) sits on."""
    return sorted(s['id'] for s in stories if any(e['item']['link'] == link_ for e in s['entries']))


# -------------------------------------------------------------------- items

def item(title, summary='', source='The Register', link=None, published=None, kind='news', **kw):
    """An item as link_stories reads it. Links are fixed, never from hash(), so a check is
    the same under every hash seed."""
    it = {'source_id': re.sub(r'\W+', '', source.lower()), 'source': source, 'categories': [], 'title': title,
          'summary': summary, 'link': link or 'https://news.test/' + re.sub(r'\W+', '-', title.lower()).strip('-'),
          'published': published or at(10), 'kind': kind}
    it['key'] = d.normalize_url(it['link'])
    it.update(kw)
    return it


def kev_item(cve, vendor, product, added, name=None, desc='A vulnerability.', now=T_FIRST):
    """A KEV feed item, as parse_kev makes it."""
    body = kev_json([kev_entry(cve, vendor, product, added, name or '%s %s Vulnerability' % (vendor, product),
                               desc=desc)], '2026-11-18T13:05:12.345Z', '2026.11.18')
    its = d.parse_kev(body, 'cisa_kev', 'CISA KEV', now)
    for it in its:
        it['key'] = d.normalize_url(it['link'])
    return its


# ----------------------------------------------------------------- fixed priors

def kev_rec(cve, vendor, product, added, name):
    return d.kev_record({'cveID': cve, 'vendorProject': vendor, 'product': product, 'dateAdded': added,
                         'vulnerabilityName': name, 'dueDate': '2026-11-16', 'knownRansomwareCampaignUse': 'Unknown',
                         'forensicTriage': 'No', 'cwes': []})


def prior_stories(last_seen):
    """The PHP2Shell and Linux Kernel stories as stories.json saves them. PHP2Shell learned
    its name from The Hacker News on Oct 27 beside CVE-2026-109618, then gained PHP
    CVE-2026-115560 through the name (the shape of a real case), so its keys list the name between
    the two id groups: the frozen ids are the ones before the name (plan P3)."""
    php = {
        'title': 'PHP2Shell', 'keys': PHP_IDS + ['PHP2Shell', 'CVE-2026-115560'], 'terms': ['PHP'],
        'kev': [kev_rec(c, 'PHP Group', 'PHP', '2026-10-26', 'PHP Group PHP Remote Code Execution Vulnerability')
                for c in PHP_IDS],
        'first_seen': '2026-10-22T12:00:00+00:00', 'last_seen': last_seen,
        'seen': {'https://reg.test/php2shell-bypass': '2026-10-22', 'https://thn.test/php2shell': '2026-10-27'},
        'learned': [{'key': 'PHP2Shell', 'source': 'The Hacker News', 'date': '2026-10-27',
                     'title': 'CISA Confirms Active Exploitation of Two PHP2Shell Flaws', 'via': 'key',
                     'match': 'CVE-2026-109618'},
                    {'key': 'CVE-2026-115560', 'source': 'SecurityWeek', 'date': '2026-11-19',
                     'title': 'PHP Readies Critical Security Updates to Patch Another RCE Flaw', 'via': 'key',
                     'match': 'PHP2Shell'}],
        'exploited_by': {'The Hacker News': '2026-10-27'},
    }
    kernel = {
        'title': 'Linux Kernel', 'keys': [KERNEL_CVE], 'terms': ['Linux Kernel'],
        'kev': [kev_rec(KERNEL_CVE, 'Linux', 'Kernel', '2026-10-28',
                        'Linux Kernel Missing Initialization of a Variable Vulnerability')],
        'first_seen': '2026-10-28T12:00:00+00:00', 'last_seen': last_seen,
        'seen': {'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=cve-2026-46300':
                 '2026-10-28', 'https://bc.test/linux-kernel-root': '2026-11-03'},
        'learned': [],
    }
    return {'cve-2026-109618': php, 'cve-2026-46300': kernel}


LIVE_PRIOR = prior_stories('2026-11-17T14:00:00+00:00')      # seen the day before the harness day
EXPIRED_PRIOR = prior_stories('2026-10-10T14:00:00+00:00')   # idle 39 days on Nov 18: dropped


# --------------------------------------------------------------- the names day
# 2026-11-18. The Grafana story (CVE-2026-7008) learns GrafanaGhost at 9 AM: The Register
# opens it on the id, BleepingComputer names the flaw beside it. The Zyxel story
# (CVE-2026-7017) learns ZyxelBleed at the 5 PM update the same way.

NAMES_MORNING_ROWS = {
    'The Register': [('Grafana CVE-2026-7008 flaw patched', 'https://reg.test/grafana-patch',
                      'Grafana Labs fixed a flaw.', at(8, 30)),
                     ('PHP2Shell exploited again in attacks on PHP servers', 'https://reg.test/php2shell-again',
                      'Attackers keep exploiting PHP2Shell.', at(9, 15))],
    'BleepingComputer': [('GrafanaGhost: Grafana CVE-2026-7008 flaw exploited in attacks',
                          'https://bc.test/grafanaghost', 'Attackers exploited the GrafanaGhost flaw.', at(10)),
                         ('Linux Kernel CVE-2026-46300 exploited to root servers', 'https://bc.test/kernel-root',
                          'The Linux Kernel flaw lets attackers gain root.', at(10, 30))],
    'SecurityWeek': [('Linux Kernel CVE-2026-46300 patch backported by distros', 'https://sw.test/kernel-backport',
                      'Distributions backported the Linux Kernel fix.', at(11))],
}
NAMES_AFTERNOON_ROWS = {
    'The Hacker News': [('Zyxel NAS CVE-2026-7017 patch released', 'https://thn.test/zyxel-patch',
                         'Zyxel fixed a NAS flaw.', at(15, 30)),
                        ('ZyxelBleed: Zyxel NAS CVE-2026-7017 exploited in attacks', 'https://thn.test/zyxelbleed',
                         'Attackers exploited the ZyxelBleed flaw in Zyxel NAS devices.', at(17, 30))],
}
NAMES_MORNING = FeedSet(NAMES_MORNING_ROWS, H.KEV_MORNING)
NAMES_AFTERNOON = NAMES_MORNING.plus(NAMES_AFTERNOON_ROWS, kev=H.KEV_AFTERNOON)

# The PolyShell sighting (S3.6): The Hacker News's headline carries Brotli's CVE and names
# Adobe Commerce, so it sits on two stories; a Bluesky post names PolyShell too, and posts
# never count. Adobe Commerce and Magento and Google Brotli were listed the day before.
KEV_TWO = kev_json([OLD_KEV,
                    kev_entry('CVE-2026-48356', 'Adobe', 'Commerce and Magento', DAY_BEFORE,
                              'Adobe Commerce and Magento Open Source Improper Input Validation Vulnerability'),
                    kev_entry(BROTLI_CVE, 'Google', 'Brotli', DAY_BEFORE, 'Google Brotli Memory Corruption Vulnerability')],
                   '2026-11-18T13:05:12.345Z', '2026.11.18')
POLY_LINK = 'https://thn.test/polyshell-brotli'
POLY = FeedSet({
    'The Hacker News': [('Adobe Commerce PolyShell Attacks Breach Hundreds of Stores as Brotli Exploit Traffic Emerges',
                         POLY_LINK, 'CISA added CVE-2026-111497 to the KEV catalog.', at(9))],
    'Kevin Beaumont, Bluesky': [('PolyShell is everywhere on my Adobe Commerce honeypots, CVE-2026-48356 exploited',
                                 'https://bsky.test/beaumont-polyshell',
                                 'PolyShell is everywhere on my Adobe Commerce honeypots, CVE-2026-48356 exploited',
                                 at(9, 30))]}, KEV_TWO)


def grafana_learned(ids=('CVE-2026-7008',), story='cve-2026-7008', **over):
    """A learned register entry for GrafanaGhost, taught on Nov 10 (for the conflict and bind checks)."""
    e = {'kind': 'flaw', 'ids': list(ids), 'story': story, 'first_seen': '2026-11-10', 'first_seen_at': None,
         'taught_by': {'source': 'BleepingComputer', 'date': '2026-11-10', 'link': 'https://bc.test/grafanaghost-1',
                       'title': 'GrafanaGhost: Grafana CVE-2026-7008 flaw exploited', 'how': 'named it beside CVE-2026-7008'},
         'last_seen': '2026-11-10'}
    e.update(over)
    return e


# ------------------------------------------------------------------ the sandbox

class NamesSandbox(H.Sandbox):
    """afternoon_harness.Sandbox, with keys handed to main(). main() reads keys.json from
    its own folder (digest.HERE) and has no other hook, so the sandbox points HERE at a
    temp folder holding copies of feeds.json, profile.json and critical_software.json and
    the keys given (as today's code can read them: run_keys). prior: a stories.json to
    start from."""

    def __init__(self, keys=None, prior=None, raw_keys=False, env=None):
        H.Sandbox.__init__(self, env)
        self.keys = names_keys() if keys is None else keys
        self.raw_keys = raw_keys
        self.prior = prior

    def __enter__(self):
        H.Sandbox.__enter__(self)
        try:
            here = self.path('scripts')
            os.makedirs(here)
            for n in ('feeds.json', 'profile.json', 'critical_software.json'):
                shutil.copyfile(os.path.join(HERE, n), os.path.join(here, n))
            self.patch(d, 'HERE', here)
            # ROOT too, so a path built from it lands in the sandbox (security review, L3)
            self.patch(d, 'ROOT', self.root)
            self.set_keys(self.keys, raw=self.raw_keys)
            if self.prior is not None:
                os.makedirs(self.state_dir, exist_ok=True)
                with io.open(self.path('state', 'stories.json'), 'w', encoding='utf-8') as f:
                    json.dump(self.prior, f, indent=2, ensure_ascii=False, sort_keys=True)
        except BaseException:
            # a failure part way still undoes the patches and removes the temp root (L2)
            self.__exit__(*sys.exc_info())
            raise
        return self

    def set_keys(self, keys, raw=False):
        """Write keys.json for main(): as given when raw, else as today's code reads them."""
        with io.open(self.path('scripts', 'keys.json'), 'w', encoding='utf-8') as f:
            json.dump(keys if raw else run_keys(keys), f, indent=2, ensure_ascii=False)

    # --- the register

    def names_file(self):
        """state/names.json in the sandbox. Once P3 adds digest.names_path, it must point
        inside the sandbox too, or a renamed check run from the main checkout would write
        the live register (security review, L3)."""
        fn = getattr(d, 'names_path', None)
        if callable(fn):
            got, root = (os.path.normcase(os.path.abspath(p)) for p in (fn(), self.root))
            try:
                inside = os.path.commonpath([got, root]) == root
            except ValueError:  # another drive: outside
                inside = False
            need(inside, 'digest.names_path() follows STATE into the sandbox', fn())
        return self.path('state', 'names.json')

    def has_names(self):
        return os.path.exists(self.names_file())

    def names(self):
        """state/names.json, read; a Missing when the run wrote none."""
        need(self.has_names(), 'the run writes state/names.json (plan P3)', sorted(os.listdir(self.state_dir))
             if os.path.isdir(self.state_dir) else 'no state folder')
        with io.open(self.names_file(), encoding='utf-8') as f:
            return json.load(f)

    def names_bytes(self):
        if not self.has_names():
            return None
        with open(self.names_file(), 'rb') as f:
            return f.read()

    def write_names(self, reg):
        os.makedirs(self.state_dir, exist_ok=True)
        with io.open(self.names_file(), 'w', encoding='utf-8') as f:
            json.dump(reg, f, indent=2, ensure_ascii=False, sort_keys=True)


def names_morning(sb, model=None, feeds=NAMES_MORNING):
    rc = sb.run(when=T_FIRST, feeds=feeds, model=model)
    if rc != 0:
        raise SetupError('the names day\'s 9 AM run returned %r: %s' % (rc, H.short(sb.out[-1][-400:])))
    return sb.issue()


def names_update(sb, model=None, feeds=NAMES_AFTERNOON):
    rc = sb.run(when=T_UPDATE, feeds=feeds, model=model)
    if rc != 0:
        raise SetupError('the names day\'s 5 PM update returned %r: %s' % (rc, H.short(sb.out[-1][-400:])))
    return sb.issue()


def learned(reg, name):
    """The register's learned entry for name, any case, or None."""
    for k, v in ((reg or {}).get('learned') or {}).items():
        if k.lower() == name.lower():
            return v
    return None


def card_text(data, sid=None, title=None):
    """The card (by story id or title) as JSON text, or ''."""
    for _, c in H.all_cards(data):
        if (sid and c['id'] == sid) or (title and c['title'] == title):
            return H.text_of(c)
    return ''


def text_only(html):
    """A page's words: tags and styles out, entities read, spaces folded."""
    return re.sub(r'\s+', ' ', H.html_mod.unescape(re.sub(r'<[^>]+>', ' ', H.strip_style(html))))


# -------------------------------------------------------------- the wrappers
# Each new entry point the plan names, called in one place. A function that does not
# exist yet is a Missing naming the PR that adds it, never a bare AttributeError.

def need_fn(obj, name, pr):
    fn = getattr(obj, name, None)
    if not callable(fn):
        raise Missing('%s.%s does not exist yet (%s)' % (getattr(obj, '__name__', type(obj).__name__), name, pr))
    return fn


def check_keys(keys):
    """digest.check_keys (P1): the problems with a keys.json, as a list of text. The plan
    says main() calls it before locked() and exits 2 on a problem; it does not say how
    problems come back, so a returned list and a raised ValueError both count."""
    fn = need_fn(d, 'check_keys', 'P1')
    try:
        got = fn(keys)
    except ValueError as e:
        return [str(e)]
    if got is None or got is True:
        return []
    if isinstance(got, str):
        return [got]
    return list(got)


def name_in(item_, name, keys):
    """digest.name_in(item, name, keys) (P1): where the item names a register name, or None."""
    return need_fn(d, 'name_in', 'P1')(item_, name, keys)


def starting_register(saved, prior):
    """digest.starting_register(saved, prior) (P3), with state/ pointed away from the live one."""
    fn = need_fn(d, 'starting_register', 'P3')
    with offline_paths():
        return fn(saved, prior)


def introduced_names(item_, keys):
    """digest.introduced_names(item, keys) (P6): names a 'dubbed' sentence introduces."""
    return list(need_fn(d, 'introduced_names', 'P6')(item_, keys) or [])


# The plan calls the showcase method Filter.names(n), but Filter already has an attribute
# 'names' (the private feeds' names, a set, read all through showcase.py). P3 must give
# the method another name; this is the one the checks expect. Change it here if P3 picks
# a different one.
FILTER_NAMES_METHOD = 'names_register'


def filter_names(flt, reg):
    fn = getattr(flt, FILTER_NAMES_METHOD, None)
    if not callable(fn):
        raise Missing('showcase.Filter.%s does not exist yet (P3; the plan\'s Filter.names would clash with the '
                      'existing names attribute)' % FILTER_NAMES_METHOD)
    return fn(reg)


def names_model(keys, register, issues, shipped_days):
    """digest.names_model(keys, register, issues, shipped_days) (P8)."""
    return need_fn(d, 'names_model', 'P8')(keys, register, issues, shipped_days)


def render_names(model):
    """issue.render_names(model) (P8): the names page's HTML."""
    return need_fn(issue, 'render_names', 'P8')(model)


def triage_lines(sb, when=T_FIRST, feeds=NAMES_MORNING):
    """--triage-list's printed lines."""
    sb.run(['--triage-list'], when=when, feeds=feeds)
    return [ln for ln in sb.out[-1].splitlines() if ln.strip()]


def watchlist_lines(sb, when=T_FIRST, feeds=NAMES_MORNING):
    sb.run(['--watchlist'], when=when, feeds=feeds)
    return [ln for ln in sb.out[-1].splitlines() if ln.strip()]


# words S6.12 and the user's writing rules keep out of what the build adds
EM_DASH, ARROW = '\u2014', '\u2192'
BANNED_WORDS = re.compile(r'\blimit(?:s|ation|ations)?\b', re.I)


def style_problems(text):
    out = []
    if EM_DASH in text:
        out.append('an em dash')
    if ARROW in text:
        out.append('the arrow glyph')
    m = BANNED_WORDS.search(text)
    if m:
        out.append("the word '%s'" % m.group(0))
    return out


def approval():
    """fixtures/names/approval.json (plan P2): approved, left_out, boundary, exact."""
    need(os.path.exists(APPROVAL), 'fixtures/names/approval.json exists: the approval round writes it before P2 '
         '(spec C3)')
    with io.open(APPROVAL, encoding='utf-8') as f:
        return json.load(f)


def object_entries(keys):
    """named_flaws as objects; a Missing when any entry is still a plain string."""
    raw = keys['named_flaws']
    strings = [n for n in raw if not isinstance(n, dict)]
    need(not strings, 'every named_flaws entry is an object (S1.1)', strings[:4])
    return raw
