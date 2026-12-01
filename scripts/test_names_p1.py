#!/usr/bin/env python3
"""Checks for the names build, P1: the list as objects, and exact matching (spec build
step 1, criteria S1.1 to S1.10; plan P1).

Written before the code as names_p1_checks.py (P0) and renamed with it. Two checks were
adjusted when the code landed: the S1.4 headline 'Citrix Bleed 2 flaws patched in
NetScaler' read as a patch roll-up, which keeps no names, so it says 'exploited'; and
the bad entries for check_keys are appended as they are, since names_keys(extra=) now
replaces a same-name entry and hid the duplicate. The review-round cases at the end
were added with the code, from the 2026-11-25 code and security reviews. Run it from
this folder:

    python test_names_p1.py            # every check
    python test_names_p1.py "match:"   # the checks whose name holds the text

Measured at PR time, not checked here: S1.11 (the replay from Nov 2 on a copy, every
moved item listed by day with the fix that explains it). The other half of S1.10,
test_digest.py and the other offline suites passing, is the full suite.

S1.1 and S1.8 read the real keys.json; the rest use names_harness's fixture keys.
"""
import os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import names_harness as N  # noqa: E402
from names_harness import d, need, pre, arrange, Suite, item, entry, names_keys, names_of, tag  # noqa: E402

S = Suite('Names build, P1 (the list as objects, exact matching)')


@S.case('keys: named_flaws entries are objects with the plan\'s fields', 'S1.1')
def _():
    entries = N.object_entries(N.real_keys())
    for e in entries:
        need(isinstance(e.get('name'), str) and e['name'], 'every entry has a name', e)
        need(e.get('kind') in N.KINDS, '%s has a kind of flaw, technique or attack' % e.get('name'), e.get('kind'))
        need(isinstance(e.get('ids'), list), '%s has an ids list' % e['name'], e.get('ids'))
        need('source' in e and 'checked' in e, '%s has source and checked' % e['name'], sorted(e))
        need(set(e) <= set(N.FIELDS), '%s carries only the plan\'s fields' % e['name'], sorted(set(e) - set(N.FIELDS)))
        need(e['checked'] is not None or not e['ids'], '%s: checked is null only while ids is empty' % e['name'], e)
    names = [e['name'] for e in entries]
    need(len(names) >= 14, 'the classics are all converted (one regreSSHion)', names)


@S.case('keys: check_keys refuses a plain string and other bad entries', 'S1.1, S1.8')
def _():
    good = names_keys()
    need(N.check_keys(good) == [], 'the fixture keys pass check_keys', N.check_keys(good))
    bad = names_keys()
    bad['named_flaws'].append('Log4Shell')
    got = N.check_keys(bad)
    need(got and any('Log4Shell' in p for p in got), 'a plain string entry is a problem that names it', got)
    for why, e in (('an unknown kind', entry('KeyDrift', 'malware')),
                   ('ids with checked null', entry('Gamma2Shell', 'flaw', ['CVE-2026-7001'], checked=None)),
                   ('no kind', {'name': 'Delta2Shell', 'ids': [], 'source': 'https://news.test/x', 'checked': None}),
                   ('a duplicate name in another case', entry('fragnesia', 'flaw', [N.KERNEL_CVE])),
                   ('a variant equal to another entry\'s name', entry('Bleedy', 'flaw', [], variants=['Citrix Bleed']))):
        # appended as is: names_keys(extra=) would replace a same-name entry, hiding the duplicate
        k = names_keys()
        k['named_flaws'].append(e)
        got = N.check_keys(k)
        need(got, 'check_keys finds %s a problem' % why, e)


@S.case('keys: main() stops with exit 2 and a note on a bad list, before fetching', 'S1.1')
def _():
    bad = names_keys()
    bad['named_flaws'].append('Log4Shell')
    with N.NamesSandbox(keys=bad, raw_keys=True) as sb:
        try:
            rc = sb.run(when=N.T_FIRST, feeds=N.NAMES_MORNING)
        except Exception as e:  # today's code fetches, then crashes in named_in on the object entries
            rc = 'raised %s: %s' % (type(e).__name__, e)
        need(sb.fetched == [], 'a keys.json problem stops the run before any fetch', sb.fetched[:3])
        need(rc == 2, 'main() returns 2', rc)
        need(not os.path.exists(sb.issue_path()), 'no issue is written')
        need(os.path.exists(d.PROBLEM_FILE), 'report_problem writes the Desktop note')
        with open(d.PROBLEM_FILE, encoding='utf-8') as f:
            note = f.read()
        need('keys.json' in note and 'Log4Shell' in note, 'the note names keys.json and the bad entry', note)


@S.case('match: case: exact (Terrapin)', 'S1.2')
def _():
    k = names_keys()
    got, legacy = names_of(item('A terrapin of a bug in SSH clients'), k)
    need('Terrapin' not in got, "'A terrapin of a bug' gets no Terrapin key%s" % tag(legacy), got)
    got, legacy = names_of(item('Terrapin attack hits SSH servers'), k)
    need(got == ['Terrapin'], "'Terrapin attack hits SSH servers' keys Terrapin%s" % tag(legacy), got)


@S.case('match: a sequel number stops the shorter name, a counting word does not', 'S1.3, S1.4')
def _():
    alone = names_keys(drop=['Citrix Bleed 2'])
    for title in ('Citrix Bleed 2 exploited in the wild', 'Citrix Bleed v3 hits NetScaler gateways',
                  'Citrix Bleed 2.0 under attack', 'Citrix Bleed V2 flaw exploited'):
        got, legacy = names_of(item(title), alone)
        need('Citrix Bleed' not in got, "with only 'Citrix Bleed' listed, %r gets no 'Citrix Bleed' key%s"
             % (title, tag(legacy)), got)
    got, legacy = names_of(item('Citrix Bleed 2 exploited in the wild'), names_keys())
    need(got == ['Citrix Bleed 2'], "with 'Citrix Bleed 2' listed too, it keys 'Citrix Bleed 2' and nothing else%s"
         % tag(legacy), got)
    # S1.4: a number followed by a counting word is a count, not a sequel
    for title, want in (('Log4Shell 4 years later: still exploited', 'Log4Shell'),
                        ('MongoBleed 87K servers exposed', 'MongoBleed'),
                        # not 'patched in': that reads as a patch roll-up, which keeps no names
                        ('Citrix Bleed 2 flaws exploited in NetScaler gateways', 'Citrix Bleed')):
        got, legacy = names_of(item(title), alone)
        need(want in got, '%r keys %s%s' % (title, want, tag(legacy)), got)


@S.case('match: the coined-name pattern takes a sequel marker', 'S1.5')
def _():
    got, legacy = names_of(item('CitrixBleed 3 under attack'), names_keys())
    need('CitrixBleed 3' in got and 'CitrixBleed' not in got,
         "'CitrixBleed 3 under attack' keys 'CitrixBleed 3', not 'CitrixBleed'%s" % tag(legacy), got)


@S.case('match: the longest listed name wins (Shai-Hulud 2.0)', 'S1.6')
def _():
    got, legacy = names_of(item('Shai-Hulud 2.0 worm hits npm'), names_keys())
    need(got == ['Shai-Hulud 2.0'], "only 'Shai-Hulud 2.0' keys it%s" % tag(legacy), got)
    got, legacy = names_of(item('Shai-Hulud 2.0 worm hits npm'), names_keys(only=N.classics()))
    need(got == [], 'with the 15 classics alone it gets no key%s' % tag(legacy), got)


@S.case('match: a variant keys under its entry\'s name and is never a key itself', 'S1.7')
def _():
    k = names_keys()
    got, legacy = names_of(item('Sha1-Hulud worm returns to npm'), k)
    need(got == ['Shai-Hulud 2.0'], "an item naming 'Sha1-Hulud' keys 'Shai-Hulud 2.0'%s" % tag(legacy), got)
    (stories, _, _), legacy = N.link([item('Sha1-Hulud worm returns to npm, stealing tokens'),
                                      item('Sha1-Hulud spreads through more npm packages', source='SecurityWeek',
                                           published=N.at(11))], k)
    allk = [x for s in stories for x in s['keys']]
    need('Sha1-Hulud' not in allk and 'Shai-Hulud 2.0' in allk,
         'the story is keyed by the entry\'s name and never by the variant%s' % tag(legacy), allk)


@S.case('match: whole words only', 'plan P1 (whole words)')
def _():
    k = names_keys()
    for title, name in (('Dirty Pipeline tool speeds up CI builds after flaw fix', 'Dirty Pipe'),
                        ('Follinas and other exploit kits sold on forums', 'Follina'),
                        # not Terrapin: its case: exact already stops a lowercase match
                        ('ProxyShells and web shells found on old Exchange boxes', 'ProxyShell')):
        got, legacy = names_of(item(title), k)
        need(name not in got, '%r does not key %s%s' % (title, name, tag(legacy)), got)


@S.case('keys: keys.json holds one regreSSHion, and one key comes back', 'S1.8')
def _():
    raw = N.real_keys()['named_flaws']
    low = [(n['name'] if isinstance(n, dict) else n).lower() for n in raw]
    need(low.count('regresshion') == 1, 'keys.json holds one regreSSHion entry',
         [n for n in raw if (n['name'] if isinstance(n, dict) else n).lower() == 'regresshion'])
    got = [x for x in d.item_keys(item('regreSSHion fixed in OpenSSH'), N.real_keys())
           if d.key_kind(x, N.real_keys()) == 'name']
    need(got == ['regreSSHion'], "'regreSSHion fixed' gets one key", got)


@S.case('link: a saved story\'s case: exact name keys only as written', 'S1.9')
def _():
    prior = {'cve-2023-48795': {'title': 'Terrapin', 'keys': ['CVE-2023-48795', 'Terrapin'], 'terms': [], 'kev': [],
                                'first_seen': '2026-11-10T12:00:00+00:00', 'last_seen': '2026-11-17T12:00:00+00:00',
                                'seen': {'https://news.test/terrapin-1': '2026-11-10'}, 'learned': []}}
    low = item('Researchers exploit a terrapin of a bug in SSH clients', link='https://news.test/terrapin-low')
    up = item('Terrapin attack still hits SSH servers', source='SecurityWeek', link='https://news.test/terrapin-up',
              published=N.at(11))
    (stories, _, _), legacy = N.link([low, up], names_keys(), prior)
    need(N.homes(stories, up['link']) == ['cve-2023-48795'], 'the item naming Terrapin as written joins the story%s'
         % tag(legacy), N.homes(stories, up['link']))
    need(N.homes(stories, low['link']) == [], "the known-names pass does not key 'a terrapin of a bug'%s" % tag(legacy),
         N.homes(stories, low['link']))


@S.case('match: name_in finds PHP2Shell in both headlines; PowerShell and Meltdown stay out', 'S1.10')
def _():
    k = names_keys()
    php = item('PHP2Shell exploited')
    sans = item('(Reliable)? php2shell exploitability, (Fri, Oct 23rd)', source='SANS ISC')
    need(N.name_in(php, 'PHP2Shell', k), "name_in finds PHP2Shell in 'PHP2Shell exploited'")
    need(N.name_in(sans, 'PHP2Shell', k), "name_in finds PHP2Shell in SANS ISC's '(Reliable)? php2shell exploitability'")
    need(not N.name_in(item('A terrapin of a bug'), 'Terrapin', k), "name_in honours case: exact ('a terrapin')")
    for title, word in (('PowerShell scripts abused to drop malware after exploit', 'PowerShell'),
                        ('Meltdown-style flaw found in new chips', 'Meltdown')):
        got, legacy = names_of(item(title), k)
        need(word not in got, '%s is still excluded%s' % (word, tag(legacy)), got)
    for title in (php['title'], sans['title']):
        got, legacy = names_of(item(title), k)
        need('PHP2Shell' in got, '%r keys PHP2Shell%s' % (title, tag(legacy)), got)


# ---------------------------------------------------------------- review round
# Added with the code after the 2026-11-25 code and security reviews: each case is a
# failing input a reviewer gave, so the fix stays fixed.

def _keys_on(stories, link_):
    return sorted({k for s in stories if any(e['item']['link'] == link_ for e in s['entries']) for k in s['keys']})


@S.case('link: a quoted phrase follows the sequel rule, case: exact and variants', 'review F1')
def _():
    alone = names_keys(drop=['Citrix Bleed 2'])
    sequel = item('Citrix Bleed 2 flaw exploited in NetScaler', source='SecurityWeek', published=N.at(12))
    (stories, _, _), _l = N.link([item("Hackers exploit 'Citrix Bleed' flaw again"),
                                  item("'Citrix Bleed' exploitation continues", source='BleepingComputer',
                                       published=N.at(11)), sequel], alone)
    # its entry, not the story's keys: the vendor join may still seat it on the Citrix
    # Bleed card (how=vendor), which is P4's to settle (S4.3)
    joins = [(e.get('how'), e.get('match')) for s in stories for e in s['entries'] if e['item']['link'] == sequel['link']]
    need(('key', 'Citrix Bleed') not in joins,
         "a quoted 'Citrix Bleed' does not key 'Citrix Bleed 2 flaw exploited'", joins)
    low = item('Researchers exploit a terrapin of a bug in SSH clients', source='SecurityWeek', published=N.at(12))
    (stories, _, _), _l = N.link([item("Researchers detail 'Terrapin' SSH flaw"),
                                  item("'Terrapin' attack downgrades SSH security", source='BleepingComputer',
                                       published=N.at(11)), low], names_keys())
    need(N.homes(stories, low['link']) == [], "a quoted 'Terrapin' does not key 'a terrapin of a bug'",
         _keys_on(stories, low['link']))
    (stories, _, _), _l = N.link([item("'Sha1-Hulud' worm hits npm"),
                                  item("npm worm 'Sha1-Hulud' spreads", source='BleepingComputer', published=N.at(11)),
                                  item('Shai-Hulud 2.0 worm returns', source='SecurityWeek', published=N.at(12))],
                                 names_keys())
    allk = [k for s in stories for k in s['keys']]
    need('Sha1-Hulud' not in allk and len([s for s in stories if 'Shai-Hulud 2.0' in s['keys']]) == 1,
         "a quoted variant opens no story of its own: one story, keyed 'Shai-Hulud 2.0'",
         [(s['id'], s['keys']) for s in stories])


@S.case('link: a quoted lone word is no name, and a quote never joins two CVEs', 'review security H')
def _():
    forti = item('Fortinet FortiWeb vulnerability CVE-2026-11111 exploited', source='SecurityWeek', published=N.at(11))
    ivanti = item('Ivanti EPMM vulnerability CVE-2026-22222 exploited', source='BleepingComputer', published=N.at(12))
    (stories, _, _), _l = N.link([item('Weekly musings: "Vulnerability" is the word of the year'), forti, ivanti],
                                 names_keys())
    need(not set(N.homes(stories, forti['link'])) & set(N.homes(stories, ivanti['link'])),
         'one quoted "Vulnerability" does not put two CVEs on one story',
         [(s['id'], s['keys']) for s in stories])
    need(not any('Vulnerability' in s['keys'] for s in stories), '"Vulnerability" keys nothing',
         [(s['id'], s['keys']) for s in stories])
    # 'Rail Ghost' is listed nowhere (the fixture lists Silent Train, which may span ids)
    a = item('"Rail Ghost" exploit CVE-2026-11111 hits FortiWeb', source='SecurityWeek', published=N.at(11))
    b = item('Rail Ghost campaign exploits Ivanti CVE-2026-22222', source='BleepingComputer', published=N.at(12))
    (stories, _, _), _l = N.link([a, b], names_keys())
    need(not set(N.homes(stories, a['link'])) & set(N.homes(stories, b['link'])),
         'a quoted phrase shared by items with different CVEs does not join them',
         [(s['id'], s['keys']) for s in stories])
    c = item('"Rail Ghost" vulnerability exploited in rail control systems', published=N.at(11))
    e = item('Rail Ghost zero-day exploited again', source='SecurityWeek', published=N.at(12))
    (stories, _, _), _l = N.link([c, e], names_keys())
    need(N.homes(stories, c['link']) and N.homes(stories, c['link']) == N.homes(stories, e['link']),
         'a two-word quoted phrase a second headline repeats still joins them',
         [(s['id'], s['keys']) for s in stories])


@S.case('match: a listed one-word name with a sequel number is a new name', 'review F2')
def _():
    k = names_keys()
    for title, want in (('PrintNightmare 2 exploited', 'PrintNightmare 2'), ('Log4Shell 2 hits Java servers', 'Log4Shell 2')):
        got, _l = names_of(item(title), k)
        need(want in got and want.rsplit(' ', 1)[0] not in got, '%r keys %r' % (title, want), got)
    kv = names_keys(extra=[entry('Citrix Bleed', 'flaw', [], variants=['CitrixBleed'])])
    got, _l = names_of(item('CitrixBleed 3 under attack'), kv)
    need('CitrixBleed 3' in got and 'Citrix Bleed' not in got,
         "with 'CitrixBleed' listed as a variant, 'CitrixBleed 3 under attack' keys 'CitrixBleed 3'", got)


@S.case('match: the sequel rule does not read across the headline and summary', 'review F3')
def _():
    k = names_keys()
    got, _l = names_of(item('Patch now for Log4Shell', '3 things to know about the flaw'), k)
    need('Log4Shell' in got, "a summary opening '3 things' does not stop the headline's Log4Shell", got)
    got, _l = names_of(item('Researchers detail FooBleed', '2 vendors affected so far'), k)
    need('FooBleed 2' not in got, "a summary opening '2 vendors' makes no 'FooBleed 2'", got)


@S.case('match: a counting word wins over a listed or saved name ending in a number', 'review F4, F5')
def _():
    k = names_keys()
    for title, want, not_want in (('Citrix Bleed 2 years later: still exploited', 'Citrix Bleed', 'Citrix Bleed 2'),
                                  ('Log4Shell 3-year anniversary brings new attacks', 'Log4Shell', None),
                                  # not 'fixed in': that reads as a patch roll-up, which keeps no names
                                  ('Spring4Shell 3 vulnerabilities still exploited', 'Spring4Shell', None)):
        got, _l = names_of(item(title), k)
        need(want in got and (not_want is None or not_want not in got), '%r keys %s' % (title, want), got)
    # a singular word after a space is the sequel's own headline, not a count, and so are
    # exploits, PoCs, patches and attacks (code review recheck, N1)
    got, _l = names_of(item('Citrix Bleed 2 flaw exploited in NetScaler'), names_keys(drop=['Citrix Bleed 2']))
    need('Citrix Bleed' not in got, "'Citrix Bleed 2 flaw' is the sequel, not a count of flaws", got)
    for title in ('Citrix Bleed 2 exploits released', 'Citrix Bleed 2 attacks surge', 'Citrix Bleed 2 PoCs published',
                  'Citrix Bleed 2 patches lag behind attacks'):
        got, _l = names_of(item(title), k)
        need(got == ['Citrix Bleed 2'], "%r keys 'Citrix Bleed 2' only" % title, got)
    got, _l = names_of(item('CitrixBleed 2 exploits hit NetScaler'), k)
    need('CitrixBleed 2' in got and 'CitrixBleed' not in got, "'CitrixBleed 2 exploits' keys 'CitrixBleed 2'", got)


@S.case('link: a saved story keyed by a spelling that becomes a variant keeps its items', 'review N2')
def _():
    prior = {'cve-2026-5555': {'title': 'HTTP2Shell', 'keys': ['CVE-2026-5555', 'HTTP2Shell'], 'terms': [], 'kev': [],
                               'first_seen': '2026-11-10T12:00:00+00:00', 'last_seen': '2026-11-17T12:00:00+00:00',
                               'seen': {'https://news.test/http2shell-1': '2026-11-10'}, 'learned': []}}
    k = names_keys(extra=[entry('Node2Shell', 'flaw', [], variants=['HTTP2Shell'])])
    it = item('HTTP2Shell exploited in the wild')
    (stories, _, _), _l = N.link([it], k, prior)
    need(N.homes(stories, it['link']) == ['cve-2026-5555'], 'the item joins the saved story and opens no second one',
         [(s['id'], s['keys']) for s in stories])
    # two saved stories split the name across its spellings, in both sort orders: the
    # story holding the name keeps it (recheck, N2a)
    for var_id, name_id in (('a-variant-story', 'b-name-story'), ('b-variant-story', 'a-name-story')):
        two = {var_id: dict(prior['cve-2026-5555'], title='HTTP2Shell', keys=['CVE-2026-2222', 'HTTP2Shell']),
               name_id: dict(prior['cve-2026-5555'], title='Node2Shell', keys=['CVE-2026-1111', 'Node2Shell'])}
        named = item('Node2Shell exploited in the wild')
        other = item('Fortinet FortiWeb CVE-2026-2222 exploited', source='SecurityWeek', published=N.at(11))
        (stories, _, _), _l = N.link([named, other], k, two)
        need(N.homes(stories, named['link']) == [name_id], 'with %s sorting first, the item naming Node2Shell joins %s'
             % (min(var_id, name_id), name_id), [(s['id'], s['keys']) for s in stories])
        var = [s for s in stories if s['id'] == var_id]
        need(not var or 'Node2Shell' not in var[0]['keys'], '%s does not gain the name in its keys' % var_id,
             [(s['id'], s['keys']) for s in stories])
    it = item('CitrixBleed 3 years later, the flaw lingers')
    got, _l = names_of(it, k)
    need(('CitrixBleed 3' in got) == bool(N.name_in(it, 'CitrixBleed 3', k)),
         "named_in and name_in agree on 'CitrixBleed 3 years later'", (got, N.name_in(it, 'CitrixBleed 3', k)))
    need(not N.name_in(it, 'CitrixBleed 3', k), "a saved 'CitrixBleed 3' does not claim it", got)
    got, _l = names_of(item('Citrix Bleed V2 flaw exploited'), names_keys(drop=['Citrix Bleed 2']))
    need('Citrix Bleed' not in got, "'V2' is a version, never a count, even before 'flaw'", got)


@S.case('keys: check_keys catches stray spaces, bad ids and dates, and allows a case-only variant', 'review F6')
def _():
    for why, e in (('a name with a leading space', entry(' Gheist', 'flaw')),
                   ('an id with a trailing space', entry('Gheist', 'flaw', ['CVE-2023-4966 '],
                                                         checked={'date': '2026-11-25', 'how': 'NVD'})),
                   ('an id that is no id', entry('Gheist', 'flaw', ['Citrix Bleed'],
                                                 checked={'date': '2026-11-25', 'how': 'NVD'})),
                   ('an id listed twice', entry('Gheist', 'flaw', ['CVE-2023-4966', 'cve-2023-4966'],
                                                checked={'date': '2026-11-25', 'how': 'NVD'})),
                   ('a checked date that is not a date', entry('Gheist', 'flaw', ['CVE-2023-4966'],
                                                              checked={'date': 'last week', 'how': 'NVD'})),
                   ('an until date that does not exist', entry('Gheist', 'flaw', until='2026-02-30'))):
        k = names_keys()
        k['named_flaws'].append(e)
        need(N.check_keys(k), 'check_keys finds %s a problem' % why, e)
    k = names_keys(extra=[entry('Moonlock', 'flaw', [], case='exact', variants=['MOONLOCK'])])
    need(N.check_keys(k) == [], 'a case: exact entry may list another casing of itself', N.check_keys(k))


if __name__ == '__main__':
    sys.exit(S.run(sys.argv[1] if len(sys.argv) > 1 else None))
