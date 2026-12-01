# -*- coding: utf-8 -*-
"""Offline checks for the priority scorecard (version 2 of the marker, shadow mode).

No network: the CVE records and WordPress.org answers in fixtures/lookups/ were
downloaded once on 2026-11-03 and are read as data. lookups.get_json is replaced by a
reader of those files, and the cache goes to a temp folder.

    python test_scorecard.py
"""
import io, json, os, shutil, sys, tempfile
from datetime import datetime, timezone, timedelta

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import digest as d  # noqa: E402
import lookups  # noqa: E402
import priority as pr  # noqa: E402
import scorecard as sc  # noqa: E402

FIX = os.path.join(HERE, 'fixtures', 'lookups')
NOW = datetime(2026, 11, 3, 13, 0, tzinfo=timezone.utc)
with io.open(os.path.join(HERE, 'keys.json'), encoding='utf-8') as f:
    KEYS = json.load(f)
ENT = pr.load_profile(os.path.join(HERE, 'profile.json'))
CMAP = sc.load_categories(os.path.join(HERE, 'critical_software.json'))

failures = []


def check(name, ok, detail=''):
    print(('PASS  ' if ok else 'FAIL  ') + name + ('  [%s]' % (detail,) if detail and not ok else ''))
    if not ok:
        failures.append(name)


def fx(name):
    with io.open(os.path.join(FIX, name), encoding='utf-8') as f:
        return json.load(f)


# --- the CVE record -------------------------------------------------------------

cp = sc.record_facts(fx('CVE-2026-81648.json'))
check('record: CryptoPayment Gateway is published, assigned by WPScan', cp['state'] == 'PUBLISHED' and cp['assigner'] == 'WPScan')
check('record: its plugin slug comes from the collection and product name', cp['wp_slug'] == 'cryptopayment-gateway', cp['wp_slug'])
check("record: WPScan's own entry tagged 'exploit' counts as an exploit reference", cp['exploit_ref'])
check("record: CISA's SSVC is read from the ADP container", cp['ssvc'] == {'exploitation': 'poc', 'automatable': 'yes',
                                                                           'technical_impact': 'total'}, cp['ssvc'])
ih = sc.record_facts(fx('CVE-2024-1166.json'))
check('record: a Wordfence record gives its slug through the plugins Trac changeset',
      ih['wp_slug'] == 'image-hover-effects-addon-for-elementor', ih['wp_slug'])
rj = sc.record_facts(fx('CVE-2024-2802.json'))
check('record: a rejected reservation duplicate names the id that replaces it',
      rj['state'] == 'REJECTED' and rj['replaced_by'] == ['CVE-2024-1166'] and rj['rejected_why'] == 'duplicate', rj)
us = sc.record_facts(fx('CVE-2023-1970.json'))
check("record: the 'unsupported-when-assigned' tag is kept", 'unsupported-when-assigned' in us['tags'], us['tags'])
l4 = sc.record_facts(fx('CVE-2021-44228.json'))
check('record: Log4Shell names no WordPress plugin and reads SSVC active',
      l4['wp_slug'] == '' and (l4['ssvc'] or {}).get('exploitation') == 'active', l4)
check('record: Log4Shell has no lineage words', l4['lineage'] is None, l4['lineage'])

lin = sc.record_facts({'cveMetadata': {'cveId': 'CVE-2026-1001', 'state': 'PUBLISHED'}, 'containers': {'cna': {
    'descriptions': [{'lang': 'en', 'value': 'This issue exists because of an incomplete fix for CVE-2025-0282 in the gateway.'}]}}})
check('record: an incomplete fix names its parent CVE', lin['lineage'] == {'words': 'incomplete fix', 'parents': ['CVE-2025-0282']},
      lin['lineage'])
odd = sc.wp_slug({'affected': [{'collectionURL': 'https://wordpress.org/plugins', 'product': 'X/../Y Plugin'}]})
check('record: a slug from a product name is cut down to letters, digits and hyphens', odd == 'x-y-plugin', odd)
bad = sc.wp_slug({'references': [{'url': 'https://wordpress.org/plugins/../evil'}]})
check('record: a reference that holds no clean slug gives none', bad == '', bad)

# --- WordPress.org --------------------------------------------------------------

closed = sc.plugin_facts(fx('wp-cryptopayment-gateway.json'))
check('plugin: the closed answer keeps date and reason', closed == {
    'closed': True, 'closed_date': '2026-08-28', 'reason': 'security-issue', 'reason_text': 'Security Issue'}, closed)
open_ = sc.plugin_facts(fx('wp-image-hover-effects-addon-for-elementor.json'))
check('plugin: an open plugin keeps last updated and tested', not open_['closed'] and open_['tested'] == '7.0.8', open_)
check('plugin: WordPress majors order across 6.9 to 7.0', sc.wp_major('7.1.4') - sc.wp_major('6.9') == 2)
cur = fx('wp-version-check.json')['offers'][0]['current']

lab, why = sc.support_status(cp, closed, cur, NOW)
check('support: a plugin WordPress.org closed reads No fix will come, with the date and reason',
      lab == 'No fix will come' and 'Aug 28' in why[0] and 'Security Issue' in why[0], (lab, why))
lab, why = sc.support_status(us, None, cur, NOW)
check('support: the unsupported tag alone reads No fix will come', lab == 'No fix will come', (lab, why))
lab, why = sc.support_status(ih, open_, cur, NOW)
check('support: a maintained plugin reads nothing', lab == '' and why == [], (lab, why))
one = dict(open_, last_updated='2023-01-05 7:40am GMT')
lab, why = sc.support_status(ih, one, cur, NOW)
check('support: one soft signal is shown as a fact, never as abandoned', lab == '' and len(why) == 1, (lab, why))
two = dict(one, tested='6.4.2')
lab, why = sc.support_status(ih, two, cur, NOW)
check('support: two soft signals read Likely abandoned', lab == 'Likely abandoned' and len(why) == 2, (lab, why))
forum = dict(open_, support_threads=24, support_threads_resolved=1, tested='6.5')
lab, why = sc.support_status(ih, forum, cur, NOW)
check('support: an unanswered forum and an old Tested up to read Likely abandoned', lab == 'Likely abandoned', (lab, why))

# --- EO 14028 map ----------------------------------------------------------------

check('eo: Ivanti Connect Secure is remote access', (sc.eo_category(CMAP, ['Ivanti Connect Secure flaw exploited']) or [''])[0]
      == 'Remote access and configuration management')
check("eo: 'GitHub Launches npm Firewall' matches no category (no generic words)",
      sc.eo_category(CMAP, ['GitHub Launches npm Firewall to Block Malicious Packages']) is None)
check('eo: OpenSSH is remote access (added 2026-11-09 after SSHole)',
      (sc.eo_category(CMAP, ['Hackers Exploiting OpenSSH SSHole Flaw']) or [''])[0] == 'Remote access and configuration management')
check('eo: a WordPress plugin is not EO-critical', sc.eo_category(CMAP, ['CryptoPayment Gateway WordPress plugin flaw']) is None)
for c in CMAP['requirements']:
    for t in c['terms']:
        if t.lower() in ('firewall', 'vpn', 'router', 'browser', 'backup', 'gateway', 'elastic', 'duo', 'cursor'):
            check('eo: no ordinary word in the map (%s)' % t, False)

# --- KEV history ---------------------------------------------------------------

def kv(cve, vendor, product, added, ransomware='Unknown'):
    return {'cve': cve, 'vendor': vendor, 'product': product, 'date_added': added, 'ransomware': ransomware}


CAT = {r['cve']: r for r in [kv('CVE-2023-0001', 'Ivanti', 'Connect Secure', '2024-01-10', 'Known'),
                               kv('CVE-2024-0002', 'Ivanti', 'Connect Secure', '2025-01-08'),
                               kv('CVE-2024-0003', 'Ivanti', 'Endpoint Manager', '2025-03-01'),
                               kv('CVE-2026-0004', 'Ivanti', 'Connect Secure', '2026-10-30'),
                               kv('CVE-2026-0005', 'Acme', 'Widget', '2026-10-01')]}
h = sc.kev_history(['CVE-2026-0004', 'CVE-2026-0005'], CAT)
check('history: a listed CVE counts only the earlier entries for its product',
      h['CVE-2026-0004']['product_prior'] == 2 and h['CVE-2026-0004']['vendor_prior'] == 3, h['CVE-2026-0004'])
check('history: known ransomware on an earlier entry for the product is kept', h['CVE-2026-0004']['ransomware_prior'])
check("history: a vendor's first entry reads none before it", h['CVE-2026-0005']['vendor_prior'] == 0)
h2 = sc.kev_history(['CVE-2026-0099'], CAT, {'CVE-2026-0099': {'affected': [['Ivanti', 'Connect Secure (ICS)']]}})
check("history: a CVE not in KEV is placed by its record's vendor and product",
      h2['CVE-2026-0099']['product_prior'] == 3, h2.get('CVE-2026-0099'))
check("history: KEV 'Windows' covers a record's 'Windows 10 Version 1809'",
      sc.same_product('windows', 'windows 10 version 1809') and not sc.same_product('win', 'windows 10'))
# the shadow review's section 5 table (2026-11-09): four misses, two true nones, KEV's
# names as the catalog 2026.11.09 files them, the records' as their CNAs do
S5 = {r['cve']: r for r in [
    kv('CVE-2023-2868', 'Barracuda Networks', 'Email Security Gateway (ESG) Appliance', '2023-05-26', 'Known'),
    kv('CVE-2024-0101', 'Android', 'Framework', '2024-03-05'), kv('CVE-2024-0102', 'Android', 'Kernel', '2024-06-13'),
    kv('CVE-2024-0103', 'Google', 'Chromium V8', '2024-05-16'),
    kv('CVE-2026-7273', 'Zyxel', 'GS1900 Series Switches', '2026-09-21'),
    kv('CVE-2024-0104', 'Zyxel', 'NAS', '2024-01-10'),
    kv('CVE-2024-0105', 'Linux', 'Kernel', '2024-05-30'),
    kv('CVE-2024-0106', 'SonicWall', 'SonicOS', '2024-09-09', 'Known'),
    kv('CVE-2024-0107', 'SonicWall', 'SMA100 Appliances', '2025-02-18'),
    kv('CVE-2020-7247', 'OpenBSD', 'OpenSMTPD', '2022-03-25')]}
S5_REC = {'CVE-2026-116606': {'affected': [['Barracuda Networks', 'Barracuda Email Security Gateway (ESG)']]},
          'CVE-2026-58868': {'affected': [['Google', 'Android']]},
          'CVE-2026-107441': {'affected': [['Zyxel', 'GS1900-24E firmware']]},
          'CVE-2026-98432': {'affected': [['Linux', 'Linux']]},
          'CVE-2026-109593': {'affected': [['SonicWall', 'Global Management System (GMS)']]},
          'CVE-2026-123158': {'affected': [['OpenBSD', 'OpenSSH']]}}
h5 = sc.kev_history(list(S5_REC), S5, S5_REC)
check("history: Barracuda's 'Email Security Gateway (ESG) Appliance' is the record's 'Barracuda Email Security Gateway (ESG)'",
      h5['CVE-2026-116606']['product_prior'] == 1 and h5['CVE-2026-116606']['ransomware_prior'], h5['CVE-2026-116606'])
check("history: Google's 'Android' counts KEV's vendor 'Android' entries, and not Google's Chromium",
      h5['CVE-2026-58868']['product_prior'] == 2, h5['CVE-2026-58868'])
check("history: Zyxel's 'GS1900-24E firmware' finds 'GS1900 Series Switches', not the NAS entry",
      h5['CVE-2026-107441']['product_prior'] == 1 and h5['CVE-2026-107441']['product_last'] == '2026-09-21',
      h5['CVE-2026-107441'])
check("history: Linux's 'Linux' covers KEV's Linux 'Kernel'", h5['CVE-2026-98432']['product_prior'] == 1, h5['CVE-2026-98432'])
check('history: SonicWall GMS stays none matched by name (no GMS entry)',
      h5['CVE-2026-109593']['product_prior'] == 0 and h5['CVE-2026-109593']['vendor_prior'] == 2, h5['CVE-2026-109593'])
check("history: OpenSSH is not OpenBSD's OpenSMTPD",
      h5['CVE-2026-123158']['product_prior'] == 0 and h5['CVE-2026-123158']['vendor_prior'] == 1, h5['CVE-2026-123158'])
PHPC = {r['cve']: r for r in [kv('CVE-2024-4577', 'PHP Group', 'PHP', '2024-06-12', 'Known'),
                               kv('CVE-2019-11043', 'PHP', 'PHP', '2022-03-25'),
                               kv('CVE-2016-10033', 'PHP', 'PHPMailer', '2021-11-03'),
                               kv('CVE-2026-109618', 'PHP Group', 'PHP', '2026-10-26')]}
hp = sc.kev_history(['CVE-2026-109618'], PHPC)
check("history: KEV's vendor 'PHP' counts its 'PHP' entries for PHP Group's PHP, not its PHPMailer",
      hp['CVE-2026-109618']['product_prior'] == 2, hp['CVE-2026-109618'])
check("history: KEV's 'Multiple Products' matches nothing by its form words alone",
      not sc.same_product('multiple products', 'iphone os', 'apple'))
# the five wrong lines of the 2026-11-16 shadow review, and the two that printed none
R6 = {r['cve']: r for r in [
    kv('CVE-2023-35078', 'Barracuda Networks', 'Email Security Gateway (ESG) Appliance', '2023-05-26'),
    kv('CVE-2026-111560', 'Barracuda Networks', 'Multiple Products', '2026-11-10'),
    kv('CVE-2026-40001', 'PTC', 'Windchill and FlexPLM', '2026-06-25', 'Known'),
    kv('CVE-2025-14847', 'MongoDB', 'MongoDB and MongoDB Server', '2025-12-29'),
    kv('CVE-2026-42897', 'Microsoft', 'Microsoft', '2026-05-15'),
    kv('CVE-2026-50002', 'Google', 'Chromium V8', '2026-09-09'),
    kv('CVE-2026-50003', 'Google', 'Chromium Mojo', '2026-03-01'),
    kv('CVE-2020-16010', 'Google', 'Chrome for Android UI', '2020-11-03'),
    kv('CVE-2026-125350', 'Google', 'Chromium', '2026-11-10'),
    kv('CVE-2021-41773', 'Apache', 'HTTP Server', '2021-11-03', 'Known'),
    kv('CVE-2024-24919', 'Check Point', 'Quantum Security Gateways', '2024-05-30', 'Known'),
    kv('CVE-2026-85102', 'Check Point', 'Multiple Products', '2026-09-22'),
    kv('CVE-2026-123039', 'Check Point', 'Multiple Products', '2026-11-13')]}
R6_REC = {'CVE-2026-111560': {'affected': [['Barracuda Networks', 'Barracuda Email Security Gateway (ESG)']]},
          'CVE-2026-126325': {'affected': [['PTC', 'Windchill'], ['PTC', 'FlexPLM']]},
          'CVE-2026-118383': {'affected': [['MongoDB', 'MongoDB Server']]},
          'CVE-2026-83844': {'affected': [['Microsoft', 'Microsoft Paint']]},
          'CVE-2026-58868': {'affected': [['Google', 'Android']]},
          'CVE-2026-119618': {'affected': [['Apache Software Foundation', 'Apache HTTP Server']]},
          'CVE-2026-123039': {'affected': [['checkpoint', 'Quantum Security Gateway']]}}
h6 = sc.kev_history(['CVE-2026-111560', 'CVE-2026-126325', 'CVE-2026-118383', 'CVE-2026-83844', 'CVE-2026-125350',
                     'CVE-2026-58868', 'CVE-2026-119618', 'CVE-2026-123039'], R6, R6_REC)
check("history: a CVE whose own KEV listing is 'Multiple Products' is placed by its record (Barracuda ESG)",
      h6['CVE-2026-111560']['product_prior'] == 1, h6['CVE-2026-111560'])
check("history: KEV's 'X and Y' is two products (Windchill and FlexPLM, MongoDB and MongoDB Server)",
      h6['CVE-2026-126325']['product_prior'] == 1 and h6['CVE-2026-126325']['ransomware_prior']
      and h6['CVE-2026-118383']['product_prior'] == 1, (h6['CVE-2026-126325'], h6['CVE-2026-118383']))
check("history: KEV's product 'Microsoft' names no product, so it is not Microsoft Paint",
      h6['CVE-2026-83844']['product_prior'] == 0 and h6['CVE-2026-83844']['vendor_prior'] == 1, h6['CVE-2026-83844'])
check("history: KEV's 'Chromium V8' and 'Chromium Mojo' are Chromium, last added Sep 9",
      h6['CVE-2026-125350']['product_prior'] == 2 and h6['CVE-2026-125350']['product_last'] == '2026-09-09',
      h6['CVE-2026-125350'])
check("history: ... but 'Chrome for Android UI' is not Android",
      h6['CVE-2026-58868']['product_prior'] == 0, h6['CVE-2026-58868'])
check("history: the record's 'Apache Software Foundation' finds KEV's 'Apache' HTTP Server",
      h6['CVE-2026-119618']['product_prior'] == 1 and h6['CVE-2026-119618']['ransomware_prior'], h6['CVE-2026-119618'])
check("history: Check Point's 'Multiple Products' listing finds Quantum Security Gateways by its record, not the "
      "vendor's other 'Multiple Products' entry",
      h6['CVE-2026-123039']['product_prior'] == 1 and h6['CVE-2026-123039']['product_last'] == '2024-05-30'
      and h6['CVE-2026-123039']['ransomware_prior'] and h6['CVE-2026-123039']['vendor_prior'] == 2, h6['CVE-2026-123039'])

lines = sc.card_lines({'history': h['CVE-2026-0004']})
check('history: the row says how often and when, in plain words',
      lines == ['Attackers have used this product before: 2 earlier KEV entries, the last added Jan 8, 2025, with known ransomware use.'],
      lines)
one = sc.card_lines({'history': {'vendor_prior': 1, 'product_prior': 0, 'product_last': '', 'ransomware_prior': False,
                                 'vendor_name': 'Acme', 'in_kev': False}})
check("history: one earlier entry reads 'entry', not '1 entries' (shadow review 2026-11-09)",
      one == ['Acme has 1 earlier KEV entry; none matched this product by name.'], one)
pub = sc.card_lines({'cna': 'mitre', 'published': '2000-07-12'}, '2026-11-04')
check("card: a 'published' date from another year carries the year (CVE-2000-0411 read 'published Jul 12')",
      pub == ['Assigned by mitre, published Jul 12, 2000.'], pub)
pub = sc.card_lines({'cna': 'sonicwall', 'published': '2026-11-06'}, '2026-11-07')
check("card: this year's 'published' date stays short", pub == ['Assigned by sonicwall, published Nov 6.'], pub)

# --- the decision ----------------------------------------------------------------

ATTACKED = {'exploitation': 'Reported*', 'kev': False, 'forensic_triage': False, 'module': False}
QUIET = {'exploitation': 'No Known*', 'kev': False, 'forensic_triage': False, 'module': False}
NOFIX = {'support': 'No fix will come', 'validity': 'Published'}

o, k, why = sc.decide({'CVE-2026-81648': ATTACKED}, {'CVE-2026-81648': NOFIX}, None, None, True, False, False, set())
check('decide: attacked, no fix will come, changed: Investigate with no profile match', o == pr.INVESTIGATE, (o, why))
check('decide: and says why in plain words', any('no fix will come' in x for x in why), why)
check('decide: version 1 would have said Watch for the same readings',
      pr.decide({'CVE-2026-81648': ATTACKED}, None, True)[0] == pr.WATCH)
o, _, _ = sc.decide({'CVE-2026-81648': ATTACKED}, {'CVE-2026-81648': NOFIX}, None, None, False, False, False, set())
check('decide: the same with nothing changed stays Watch', o == pr.WATCH, o)
o, _, _ = sc.decide({'CVE-2023-1970': QUIET}, {'CVE-2023-1970': NOFIX}, None, None, True, False, False, set())
check('decide: no fix will come and no attacks reported stays Read only', o == pr.READ, o)
o, _, why = sc.decide({'CVE-2026-1001': ATTACKED}, {'CVE-2026-1001': {'lineage': lin['lineage']}}, None, None, True, False,
                      False, {'CVE-2025-0282'})
check('decide: an attacked bypass of an attacked CVE reaches Investigate', o == pr.INVESTIGATE, (o, why))
o, _, _ = sc.decide({'CVE-2026-1001': ATTACKED}, {'CVE-2026-1001': {'lineage': lin['lineage']}}, None, None, True, False,
                    False, set())
check("decide: lineage to a parent nobody attacked is a reason only", o == pr.WATCH, o)
PUB = {'validity': 'Published'}
o, _, why = sc.decide({'CVE-2026-7': ATTACKED}, {'CVE-2026-7': PUB}, None,
                      ('Remote access and configuration management', 'TeamViewer'), True, False, False, set())
check('decide: EO-critical counts as reach for a CVE, like a profile match', o == pr.INVESTIGATE and 'TeamViewer' in why[0],
      (o, why))
QNAP = ('Backup/recovery and remote storage', 'QNAP')
o, _, why = sc.decide({pr.STORY: ATTACKED}, {}, None, QNAP, True, True, False, set())
check('decide: EO needs a CVE id: Plex2Shell (no id, news only) stays Read only on QNAP alone (2026-11-09)',
      o == pr.READ and not why, (o, why))
o, _, _ = sc.decide({pr.STORY: ATTACKED}, {}, None, QNAP, True, True, True, set())
check('decide: a story with no id and a research item still reads Watch, never Investigate, on the EO map', o == pr.WATCH, o)
o, _, _ = sc.decide({pr.STORY: ATTACKED}, {}, ('CI/CD and source control', 'GitLab'), QNAP, True, True, False, set())
check('decide: a story with no id and a profile match reaches Investigate as in version 1', o == pr.INVESTIGATE, o)
o, _, _ = sc.decide({'GHSA-abcd-1234-wxyz': ATTACKED}, {}, None, QNAP, True, False, False, set())
check('decide: an advisory id with no CVE takes no reach from the EO map', o == pr.WATCH, o)
o, _, _ = sc.decide({'CVE-2026-7': QUIET}, {'CVE-2026-7': PUB}, None,
                    ('Remote access and configuration management', 'TeamViewer'), True, False, False, set())
check('decide: EO-critical never lifts a flaw with no attack reports', o == pr.READ, o)
o, _, _ = sc.decide({'CVE-2026-7': QUIET}, {'CVE-2026-7': PUB}, ('AI developer tools', 'Langflow'), None, True, False,
                    False, set())
check('decide: a profile match on a flaw with no attack reports is Watch, as in version 1 (2026-11-09)', o == pr.WATCH, o)
o, _, _ = sc.decide({'CVE-2023-1970': QUIET}, {'CVE-2023-1970': NOFIX}, None, None, True, False, False, set())
check('decide: ... while no fix coming, with no attacks and no profile match, still lifts nothing', o == pr.READ, o)
o, k, _ = sc.decide({'CVE-2024-2802': ATTACKED, 'CVE-2024-1166': QUIET},
                    {'CVE-2024-2802': {'validity': 'Rejected'}, 'CVE-2024-1166': {'validity': 'Published'}},
                    None, None, True, False, False, set())
check('decide: a rejected id leaves the tree', o == pr.READ and k == 'CVE-2024-1166', (o, k))
o, _, _ = sc.decide({'CVE-2026-0004': ATTACKED}, {'CVE-2026-0004': {'history': h['CVE-2026-0004']}}, None, None, True,
                    False, False, set())
check('decide: targeting history changes no outcome', o == pr.WATCH, o)

# --- lookups: cache, cap, failures -----------------------------------------------

calls = []


def fake_get(url, timeout=20):
    calls.append(url)
    if 'cveawg' in url:
        name = url.rsplit('/', 1)[1] + '.json'
        if name == 'CVE-2099-0002.json':
            # what cveawg sends with its 404 for an id it does not serve
            return {'error': 'CVE_RECORD_DNE', 'message': 'The cve record for the cve id does not exist.'}
        if not os.path.exists(os.path.join(FIX, name)):
            raise OSError('404')
        return fx(name)
    if 'version-check' in url:
        return fx('wp-version-check.json')
    slug = url.rsplit('=', 1)[1]
    return fx('wp-%s.json' % slug)


saved_get, saved_pause = lookups.get_json, lookups.PAUSE
lookups.get_json, lookups.PAUSE = fake_get, 0
tmp = tempfile.mkdtemp()
try:
    got = lookups.lookups({'CVE-2026-81648', 'cve-2024-1166', 'CVE-2099-0001', 'not-a-cve'}, tmp, NOW, {})
    check('lookups: records read, plugins found through them, the release read once',
          set(got['cve']) == {'CVE-2026-81648', 'CVE-2024-1166', 'CVE-2099-0001'}
          and set(got['plugins']) == {'cryptopayment-gateway', 'image-hover-effects-addon-for-elementor'}
          and got['wp_current'] == cur, (sorted(got['cve']), sorted(got['plugins']), got['wp_current']))
    check('lookups: a failed record is recorded, never raised', 'error' in got['cve']['CVE-2099-0001'] and got['errors'] == 1,
          got['cve']['CVE-2099-0001'])
    dne = lookups.lookups({'CVE-2099-0002'}, tmp, NOW, {})
    check("lookups: cveawg's JSON error body for an unknown id is no record, not a published CVE",
          'CVE_RECORD_DNE' in dne['cve']['CVE-2099-0002'].get('error', '') and dne['errors'] == 1, dne['cve'])
    dne2 = lookups.lookups({'CVE-2099-0002'}, tmp, NOW, {})
    check('lookups: the cached error body still reads as no record on the next run',
          'error' in dne2['cve']['CVE-2099-0002'], dne2['cve'])
    rows_ = sc.card('CVE-2099-0002', dne['cve']['CVE-2099-0002'], {}, cur, {}, NOW, None)
    check('lookups: its card says the record is unavailable and claims no validity',
          rows_.get('record', '').startswith('unavailable') and 'validity' not in rows_, rows_)
    res = sc.card('CVE-2026-9', {'state': 'RESERVED', 'tags': []}, {}, cur, {}, NOW, None)
    check('card: a reserved record reads Reserved, not Published', res['validity'] == 'Reserved', res['validity'])
    check('lookups: only cveawg and api.wordpress.org are called',
          all(u.startswith('https://cveawg.mitre.org/api/cve/') or u.startswith('https://api.wordpress.org/') for u in calls),
          calls)
    n = len(calls)
    lookups.lookups({'CVE-2026-81648', 'CVE-2024-1166', 'CVE-2099-0001'}, tmp, NOW, {})
    check('lookups: a second run inside the cache window fetches nothing', len(calls) == n, calls[n:])
    lookups.lookups({'CVE-2026-81648'}, tmp, NOW + timedelta(days=8), {})
    check('lookups: an answer older than the cache window is fetched again', len(calls) > n)
    calls[:] = []
    capped = lookups.lookups({'CVE-2024-2802', 'CVE-2023-1970', 'CVE-2021-44228'}, tempfile.mkdtemp(dir=tmp), NOW, {},
                             max_fetches=1)
    check('lookups: the per-run cap stops new fetches and says so',
          len(calls) == 1 and sum(1 for v in capped['cve'].values() if 'lookup limit' in v.get('error', '')) == 2,
          (calls, capped['cve']))
    json.dumps(got)
    check('lookups: the result saves as JSON', True)
finally:
    lookups.get_json, lookups.PAUSE = saved_get, saved_pause
    shutil.rmtree(tmp, ignore_errors=True)

# --- the marker with and without lookups -------------------------------------------

P_NOW = datetime(2026, 11, 3, 13, 0, tzinfo=timezone.utc)


def pitem(title, summary='', source='BleepingComputer', kind='news'):
    it = {'source_id': source.lower().replace(' ', ''), 'source': source, 'categories': [], 'title': title,
          'summary': summary, 'link': 'https://example.test/%s' % abs(hash(title)), 'published': P_NOW - timedelta(hours=3),
          'kind': kind}
    it['key'] = d.normalize_url(it['link'])
    return it


its = [pitem('Hackers exploit critical CryptoPayment Gateway WordPress plugin flaw CVE-2026-81648',
             'Attackers are exploiting CVE-2026-81648 in the CryptoPayment Gateway plugin, which has no fix.')]
looked = {'cve': {'CVE-2026-81648': cp}, 'plugins': {'cryptopayment-gateway': closed}, 'wp_current': cur,
          'history': {}, 'errors': 0}


def mark(looked_):
    stories, unkeyed, left = d.link_stories(its, KEYS, {}, P_NOW)
    return d.mark_priority(stories, unkeyed, KEYS, {}, {}, ENT, '2026-11-02', P_NOW, looked=looked_)


m = mark(looked)
r = m['stories'][0]
check('marker: version 1 reads the attacked, unpatchable plugin as Watch (no profile match)', r['outcome'] == pr.WATCH,
      r['outcome'])
check('marker: version 2 reads it Investigate today', r['v2']['outcome'] == pr.INVESTIGATE, r['v2'])
# digest.score_run drops priority's no-reach line by equality when version 2 finds its own
# reach, so the two must stay one string (Nov 17, when the line was reworded)
check('marker: version 1 says no team profile entry matched; version 2, with its own reach, drops that line',
      d.NOT_REACHED == pr.NOT_REACHED and pr.NOT_REACHED in r['reasons'] and pr.NOT_REACHED not in r['v2']['reasons']
      and not any('team profile, and CISA' in x for x in r['reasons'] + r['v2']['reasons']), (r['reasons'], r['v2']))
check('marker: the run counts one story that differs', m['scorecard']['differ'] == 1, m['scorecard'])
check('marker: the card lines name the closure', any('closed the plugin on Aug 28' in x for x in r['v2']['lines']['CVE-2026-81648']),
      r['v2']['lines'])
check("marker: the version 1 counts are unchanged by version 2", m['counts'][pr.WATCH] == 1 and m['counts'][pr.INVESTIGATE] == 0,
      m['counts'])
line = d.priority_line(m)
check('marker: the console line gives both versions', 'scorecard (version 2): 1 investigate today' in line, line)
off = mark(None)
check('marker: with no lookups saved, version 2 is off and nothing else changes',
      off['scorecard'] == {'off': True} and 'v2' not in off['stories'][0] and off['counts'] == m['counts'])
broken = mark({'cve': 5})
check('marker: a version 2 failure is recorded and version 1 stands',
      'error' in broken['scorecard'] and broken['stories'][0]['outcome'] == pr.WATCH and 'v2' not in broken['stories'][0],
      broken['scorecard'])

print()
check("same_product: a plural s comes off only the last word of a longer name, so 'teams' is not "
      "'team foundation server' (code review, 2026-11-17)",
      not sc.same_product('teams', 'team foundation server')
      and sc.same_product('quantum security gateways', 'quantum security gateway'))

if failures:
    print('%d check(s) failed' % len(failures))
    sys.exit(1)
print('all checks passed')
