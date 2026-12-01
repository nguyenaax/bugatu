#!/usr/bin/env python3
"""Checks for the names build, P4: the register in linking (spec build step 3, the
linking half: S3.6 to S3.8; plan P4).

Written before the code as names_p4_checks.py (P0), every check failing on master, and
renamed with P4's code. Seven checks for the items settled before P4 (the plan's P4
section, 2026-12-01) were added and shown failing on the P3 code first. Run it from this
folder:

    python test_names_p4.py            # every check
    python test_names_p4.py "sighting" # the checks whose name holds the text

The S3.8 check (an update's new name stamped with its time) already passed at P3, since
first_seen_at is in P3's register shape; P4 keeps it as the guard that linking leaves the
stamp alone.

Measured at PR time, not checked here: R2 and R3 on the replay from Nov 2 (every moved
or newly scoped item judged).
"""
import copy, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import names_harness as N  # noqa: E402
from names_harness import (d, H, need, pre, arrange, Suite, U, at, FeedSet, names_keys, entry,  # noqa: E402
                           NamesSandbox, names_morning, names_update, learned, grafana_learned, POLY, POLY_LINK, item,
                           DAY, T_FIRST, T_UPDATE)

S = Suite('Names build, P4 (the register in linking)')


@S.case('sighting: a name on an item sitting on two stories binds to nothing', 'S3.6')
def _():
    with NamesSandbox() as sb:
        sb.run(when=T_FIRST, feeds=POLY)
        data = sb.issue()
        homes = H.places(data).get(('The Hacker News', POLY_LINK), [])
        pre(len([h for h in homes if h[0] == 'card' or h[0] == 'rows']) >= 2 or len(homes) >= 2,
            'today\'s code puts the PolyShell item under both the Adobe and the Brotli story', homes)
        saved = sb.stories()
        need(not any('PolyShell' in r.get('keys', []) for r in saved.values()), 'neither story learns PolyShell',
             {s: r['keys'] for s, r in saved.items()})
        reg = sb.names()
        need(not learned(reg, 'PolyShell'), 'PolyShell is not a learned name')
        sight = (reg.get('sightings') or {}).get('PolyShell') or []
        need(len(sight) == 1, 'PolyShell is one unbound sighting (the post names it too, and posts never count)', sight)
        s = sight[0]
        need(s.get('source') == 'The Hacker News' and s.get('link') == POLY_LINK and s.get('date') == DAY,
             'the sighting gives source, link and date', s)
        adobe = next((sid for sid, r in saved.items() if 'CVE-2026-48356' in r['keys']), None)
        brotli = next((sid for sid, r in saved.items() if N.BROTLI_CVE in r['keys']), None)
        need(sorted(s.get('stories') or []) == sorted([adobe, brotli]), 'it lists both candidate stories', s)


@S.case('conflict: curated and learned ids that differ carry nothing and show the word conflict', 'S3.7')
def _():
    keys = names_keys(extra=[entry('GrafanaGhost', 'flaw', ['CVE-2026-7999'])])
    with NamesSandbox(keys=keys) as sb:
        with arrange():
            sb.write_names({'version': 1, 'learned': {'GrafanaGhost': grafana_learned(outlets=['BleepingComputer', 'The Register'])}, 'sightings': {}})
        data = names_morning(sb)
        saved = sb.stories()
        need(not any('CVE-2026-7999' in r.get('keys', []) for r in saved.values()),
             'the curated id is carried to no story', {s: r['keys'] for s, r in saved.items()})
        sid = next((s for s, r in saved.items() if 'CVE-2026-7008' in r.get('keys', [])), None)
        card = N.card_text(data, sid=sid)
        pre(card, 'the Grafana story is a card today')
        need('conflict' in card and 'CVE-2026-7008' in card and 'CVE-2026-7999' in card,
             'the card shows both id sets with the word conflict', card[:400])
        e = learned(sb.names(), 'GrafanaGhost') or {}
        need(e.get('ids') == ['CVE-2026-7008'], 'the learned entry keeps its own ids; code never picks one', e)


@S.case('register: a name first learned at the update carries the update\'s time', 'S3.8')
def _():
    with NamesSandbox() as sb:
        names_morning(sb)
        names_update(sb)
        e = learned(sb.names(), 'ZyxelBleed') or {}
        need(e, 'ZyxelBleed, first named at the update, is a learned entry')
        need(e.get('first_seen') == DAY and H.same_time(e.get('first_seen_at'), T_UPDATE),
             'first seen 2026-11-18 at the update\'s time, 5:02 PM ET', (e.get('first_seen'), e.get('first_seen_at')))
        g = learned(sb.names(), 'GrafanaGhost') or {}
        need(g.get('first_seen_at') is None, 'the morning\'s name keeps no time', g)
        ups = [b for b in sb.backups() if b.startswith('update-')]
        need(ups and os.path.exists(sb.path('state', 'backups', ups[-1], 'names.json')),
             'the update\'s backup folder holds names.json', ups)


@S.case('known: a learned name keys items on first sight, as written, by a vendor it stores', 'S3.2, plan P4')
def _():
    # Rewritten 2026-12-01 (the analyst's call on the P4 security re-review, M1): a quoted
    # name whose story has gone keys a headline with no id only by a vendor it stores, so
    # Silent Shark stores TP-Link, and a vendor-less headline naming it stays out.
    reg = {'version': 1, 'sightings': {}, 'learned': {'Silent Shark': {
        'kind': 'attack', 'ids': [], 'vendors': ['netgear', 'tp-link'], 'story': 'silent-shark', 'first_seen': '2026-09-02',
        'first_seen_at': None,
        'taught_by': {'source': 'The Record', 'date': '2026-09-02', 'link': 'https://rec.test/silent-shark',
                      'title': "Hackers use 'Silent Shark' network", 'how': 'opened the story'},
        'last_seen': '2026-09-04'}}}
    feeds = FeedSet({'The Hacker News': [('Silent Shark crew exploits TP-Link home routers in attacks',
                                          'https://thn.test/silent-shark-routers', 'The crew exploited routers.', at(9))],
                     'SecurityWeek': [('A silent shark of a bug: Netgear router flaw exploited in attacks',
                                       'https://sw.test/router-flaw', 'Attackers exploited a router flaw.', at(10))],
                     'The Record': [('Silent Shark Crew Returns With New Tricks',
                                     'https://rec.test/silent-shark-returns', 'The crew is back.', at(11))]},
                    H.KEV_MORNING)
    with NamesSandbox() as sb:
        with arrange():
            sb.write_names(reg)
        sb.run(when=T_FIRST, feeds=feeds)
        saved = sb.stories()
        sid = next((s for s, r in saved.items() if 'Silent Shark' in r.get('keys', [])), None)
        need(sid, 'the item naming the learned name Silent Shark is keyed by it on its first headline',
             {s: r['keys'] for s, r in saved.items()})
        need('https://sw.test/router-flaw' not in saved[sid].get('seen', {}),
             "a name the pattern did not coin matches only as written: 'a silent shark of a bug' stays out")
        need('https://rec.test/silent-shark-returns' not in saved[sid].get('seen', {}),
             'a Title Case headline naming no vendor stays out (security re-review M1)')


@S.case('bind: a learned name binds to the story holding its ids', 'plan P4')
def _():
    feeds = FeedSet({'The Register': [NAMES_ROW for NAMES_ROW in N.NAMES_MORNING_ROWS['The Register']
                                      if 'Grafana' in NAMES_ROW[0]],
                     'SecurityWeek': [('Grafana CVE-2026-7008 exploited in attacks', 'https://sw.test/grafana-exploited',
                                       'Attackers exploited a Grafana flaw.', at(11))]}, H.KEV_MORNING)
    with NamesSandbox() as sb:
        with arrange():
            sb.write_names({'version': 1, 'learned': {'GrafanaGhost': grafana_learned(story='cve-2026-7008-old', outlets=['BleepingComputer', 'The Register'])},
                            'sightings': {}})
        sb.run(when=T_FIRST, feeds=feeds)
        saved = sb.stories()
        sid = next((s for s, r in saved.items() if 'CVE-2026-7008' in r.get('keys', [])), None)
        pre(sid, 'today\'s code opens a Grafana story on the id')
        need('GrafanaGhost' in saved[sid]['keys'], 'it holds GrafanaGhost although no item today names it',
             saved[sid]['keys'])


# ------------------------------------------- the items settled before P4 (2026-12-01)
# The plan's P4 section lists seven items from the P3 reviews and the first live write of
# state/names.json; the analyst took the recommended answer on each. These checks were
# shown failing on the P3 code (master d9283b5) before the P4 code was written.

QUOTED_SSHOLE = {'kind': 'attack', 'ids': [], 'story': 'cve-2026-123158', 'caught': 'quoted', 'kev': {},
                 'first_seen': '2026-11-08', 'first_seen_at': None, 'last_seen': '2026-11-11',
                 'taught_by': {'source': 'SANS Internet Storm Center', 'date': '2026-11-08', 'link': None,
                               'title': 'Scans for Sshole Vulnerability (CVE-2026-123158), (Sun, Nov 8th)',
                               'how': 'named it beside CVE-2026-123158'}}


@S.case('quoted kind: a quoted name beside a CVE or a flaw word is a flaw; an attack word keeps it an attack',
        'P4 items (1) and (6)')
def _():
    k = names_keys()
    need(d.quoted_kind(['Scans for Sshole Vulnerability (CVE-2026-123158)'], ['CVE-2026-123158'], k) == 'flaw',
         'SSHole, named beside its CVE, is a flaw')
    need(d.quoted_kind(['New Windows SignDrop zero-day gives hackers SYSTEM privileges'], [], k) == 'flaw',
         'SignDrop, with no id, is a flaw by its headline\'s flaw word (zero-day)')
    need(d.quoted_kind(["Hackers use 'Silent Shark' network against home routers"], [], k) == 'attack',
         'a quoted name with no id and no flaw word is an attack')
    need(d.quoted_kind(["'Glasswing' worm exploits CVE-2026-1111 to spread"], ['CVE-2026-1111'], k) == 'attack',
         'an attack word keeps a campaign quoted beside the CVE it used an attack')


@S.case('quoted kind: a saved quoted entry is read again on load (the live SSHole entry)', 'P4 item (6)')
def _():
    reg = {'version': 1, 'sightings': {}, 'learned': {'SSHole': dict(QUOTED_SSHOLE)}}
    got = d.starting_register(reg, {}, names_keys())['learned']['SSHole']
    need(got.get('kind') == 'flaw' and got.get('ids') == ['CVE-2026-123158'],
         'SSHole loads as a flaw frozen with OpenSSH CVE-2026-123158', got)
    need(got.get('vendors') == [], 'it gains an empty vendors list', got)
    need(reg['learned']['SSHole']['kind'] == 'attack', 'the saved register itself is not changed in place')


@S.case('quoted register: an expired quoted name keys only what its stored ids and vendors allow', 'P4 item (1)')
def _():
    reg = {'version': 1, 'sightings': {}, 'learned': {'Zero Day': {
        'kind': 'flaw', 'ids': ['CVE-2026-11111'], 'vendors': ['fortinet fortiweb', 'fortinet'], 'caught': 'quoted',
        'story': 'zero-day', 'first_seen': '2026-09-02', 'first_seen_at': None, 'last_seen': '2026-09-04',
        'taught_by': {'source': 'The Record', 'date': '2026-09-02', 'link': None,
                      'title': "Fortinet 'Zero Day' CVE-2026-11111 exploited", 'how': 'named it beside CVE-2026-11111'}}}}
    k = names_keys()
    same = item('Zero Day in Fortinet FortiWeb exploited again', source='The Hacker News', published=N.at(9))
    other_id = item('Ivanti EPMM Zero Day CVE-2026-22222 exploited', source='BleepingComputer', published=N.at(10))
    other_vendor = item('Zero Day in SonicWall SMA exploited', source='SecurityWeek', published=N.at(11))
    stories, _, _ = d.link_stories([same, other_id, other_vendor], k, {}, N.at(12), register=reg)
    held = [s for s in stories if 'Zero Day' in s['keys']]
    pre(held, 'the Fortinet headline is keyed by the expired name', [(s['id'], s['keys']) for s in stories])
    on = {e['item']['title'] for s in held for e in s['entries']}
    need(same['title'] in on, 'its own vendor\'s headline is keyed by it', on)
    need(other_id['title'] not in on, 'a headline carrying another flaw\'s id is not', on)
    need(other_vendor['title'] not in on, 'an id-less headline about another vendor is not', on)


def _gate_prior():
    return {'zero-day': {'title': 'Silent Gate', 'keys': ['Silent Gate', 'vendor:Cisco'], 'terms': [], 'kev': [],
                         'first_seen': '2026-11-16T12:00:00+00:00', 'last_seen': '2026-11-17T12:00:00+00:00',
                         'seen': {}, 'learned': []}}


@S.case('hand-off: two outlets pairing a phrase with one CVE give the phrase story that CVE', 'P4 item (2)')
def _():
    a = item('Silent Gate Cisco router vulnerability now tracked as CVE-2026-55555', source='BleepingComputer',
             published=N.at(10))
    b = item('Silent Gate Cisco flaw CVE-2026-55555 exploited in attacks', source='SecurityWeek', published=N.at(11))
    (stories, _, _), _l = N.link([a, b], names_keys(), prior=_gate_prior())
    gate = next((s for s in stories if s['id'] == 'zero-day'), None)
    need(gate and 'CVE-2026-55555' in gate['keys'], 'the Silent Gate story takes CVE-2026-55555',
         [(s['id'], s['keys']) for s in stories])
    need(not any(s['id'] != 'zero-day' and 'CVE-2026-55555' in s['keys'] for s in stories),
         'no second story holds the CVE', [(s['id'], s['keys']) for s in stories])
    c = item('Silent Gate Cisco flaw CVE-2026-55555 exploited in attacks', source='BleepingComputer', published=N.at(11))
    (stories, _, _), _l = N.link([a, c], names_keys(), prior=_gate_prior())
    gate = next((s for s in stories if s['id'] == 'zero-day'), None)
    need(gate is None or 'CVE-2026-55555' not in gate['keys'], 'two headlines from one outlet hand nothing off',
         gate and gate['keys'])


@S.case('outlets: a learned entry records each outlet that named it', 'P4 item (3)')
def _():
    with NamesSandbox() as sb:
        names_morning(sb)
        e = learned(sb.names(), 'GrafanaGhost') or {}
        need(e.get('outlets') and 'BleepingComputer' in e['outlets'], 'GrafanaGhost lists BleepingComputer', e)
        need(e['outlets'] == sorted(set(e['outlets'])), 'each outlet once, sorted', e.get('outlets'))


@S.case('catalog: register-only KEV records are saved apart and never read as the catalog', 'P4 item (5)')
def _():
    rec = lambda c: {'cve': c, 'vendor': 'Acme', 'product': 'Router', 'date_added': '2026-10-01'}
    reg = {'version': 1, 'sightings': {}, 'learned': {'AcmeBleed': {
        'kind': 'flaw', 'ids': ['CVE-2026-90001'], 'story': 's', 'first_seen': '2026-10-01', 'last_seen': '2026-10-02',
        'taught_by': {}}}}
    it = item('Acme CVE-2026-90002 exploited', source='SecurityWeek', published=N.at(9))
    catalog = {'CVE-2026-90001': rec('CVE-2026-90001'), 'CVE-2026-90002': rec('CVE-2026-90002')}
    inp = d.run_inputs([it], [], {}, catalog, [], {}, N.at(12), 1, 1, names=reg)
    need(sorted(inp['catalog']) == ['CVE-2026-90002'], 'the catalog holds only what the items name', sorted(inp['catalog']))
    need(sorted(inp.get('names_catalog') or {}) == ['CVE-2026-90001'], 'the register\'s record sits in names_catalog',
         inp.get('names_catalog'))
    old = dict(inp, catalog=dict(catalog))
    old.pop('names_catalog')
    need(sorted(d.rules_catalog(old)) == ['CVE-2026-90002'],
         'an issue saved the mixed way (Dec 1) is read without the register\'s record', sorted(d.rules_catalog(old)))


@S.case('coined: a coined headline name on a product join to a named story opens its own story', 'P4 item (7)')
def _():
    k = names_keys()
    usb = item('USB2Shell Linux Kernel Flaw Lets Malicious USB Devices Gain Root Access Without Login',
               source='The Hacker News', published=N.at(9),
               summary='The flaw, dubbed "USB2Shell," is in the Linux kernel.')
    stories, _, _ = d.link_stories([usb], k, N.LIVE_PRIOR, N.at(12))
    homes_ = [s['id'] for s in stories if any(e['item'] is usb for e in s['entries'])]
    own = next((s for s in stories if 'USB2Shell' in s['keys']), None)
    need(own is not None, 'USB2Shell has a story of its own', [(s['id'], s['keys']) for s in stories])
    need(homes_ == [own['id']], 'the item sits on that story only, not under the Fragnesia story', homes_)


@S.case('bind: a learned name never binds beside a listed flaw name holding the same id', 'P4 self-review')
def _():
    k = names_keys(extra=[entry('ListedBleed', 'flaw', ['CVE-2026-90010'])])
    reg = {'version': 1, 'sightings': {}, 'learned': {'Other2Shell': {
        'kind': 'flaw', 'ids': ['CVE-2026-90010'], 'story': 'gone', 'first_seen': '2026-10-01',
        'last_seen': '2026-10-02', 'caught': 'coined', 'taught_by': {}}}}
    b = item('Acme CVE-2026-90010 exploited', source='SecurityWeek', published=N.at(9))
    stories, _, _ = d.link_stories([b], k, {}, N.at(12), register=reg)
    s = next(s for s in stories if 'CVE-2026-90010' in s['keys'])
    need('ListedBleed' in s['keys'] and 'Other2Shell' not in s['keys'],
         'the analyst\'s name binds and the learned one stays off, so the title is not changed', s['keys'])


# ------------------------------------------------- the P4 code review's cases

def _ferret_story():
    a = item('Acme VPN CVE-2026-11111 exploited, researchers call it "Quiet Ferret"', source='The Record',
             published=N.at(8))
    b = item('"Quiet Ferret" malware hits Acme VPN users', source='SecurityWeek', published=N.at(9))
    c = item('Quiet Ferret campaign widens', source='BleepingComputer', published=N.at(10))
    return [a, b, c]


@S.case('quoted kind: a saved P4 entry keeps the kind every headline gave it on the next load', 'P4 code review F1, F3')
def _():
    k = names_keys()
    flaw_entry = {'kind': 'flaw', 'ids': [], 'vendors': [], 'caught': 'quoted', 'story': 'blue-door',
                  'first_seen': '2026-11-10', 'first_seen_at': None, 'last_seen': '2026-11-10', 'kev': {},
                  'taught_by': {'source': 'X', 'date': '2026-11-10', 'link': None,
                                'title': '"Blue Door" hits Acme routers', 'how': 'opened the story'}}
    attack_entry = dict(QUOTED_SSHOLE, kind='attack', vendors=[], taught_by=dict(
        QUOTED_SSHOLE['taught_by'], title='Acme VPN CVE-2026-11111 exploited, researchers call it "Quiet Ferret"',
        how='named it beside CVE-2026-11111'))
    reg = {'version': 1, 'sightings': {}, 'learned': {'Blue Door': flaw_entry, 'Quiet Ferret': attack_entry}}
    got = d.starting_register(reg, {}, k)['learned']
    need(got['Blue Door']['kind'] == 'flaw', 'a flaw saved under P4 stays a flaw', got['Blue Door'])
    need(got['Quiet Ferret']['kind'] == 'attack' and got['Quiet Ferret']['ids'] == [],
         'an attack saved under P4 stays an attack with no ids', got['Quiet Ferret'])
    it = item('Acme VPN CVE-2026-11111 patched', source='The Register', published=N.at(9))
    stories, _, _ = d.link_stories([it], k, {}, N.at(12), register=d.starting_register(reg, {}, k))
    s = next(s for s in stories if 'CVE-2026-11111' in s['keys'])
    need('Quiet Ferret' not in s['keys'], 'it never binds onto the CVE\'s story', s['keys'])


@S.case('quoted kind: a load that reads a quoted flaw as an attack clears its KEV listing too', 'P4 code review F4')
def _():
    e = dict(QUOTED_SSHOLE, kind='flaw', ids=['CVE-2026-1111'], kev={'CVE-2026-1111': '2026-11-30'},
             taught_by=dict(QUOTED_SSHOLE['taught_by'], title='"Glasswing" worm spreads', how='opened the story'))
    e.pop('vendors', None)
    got = d.starting_register({'version': 1, 'sightings': {}, 'learned': {'Glasswing': e}}, {}, names_keys())
    g = got['learned']['Glasswing']
    need(g['kind'] == 'attack' and g['ids'] == [] and g['kev'] == {}, 'an attack keeps no ids and no KEV listing', g)


@S.case('conflict: a listed name in conflict binds by neither set, even when an item carries the list\'s id',
        'P4 code review F2, S3.7')
def _():
    k = names_keys(extra=[entry('GrafanaGhost', 'flaw', ['CVE-2026-7999'])])
    reg = {'version': 1, 'learned': {'GrafanaGhost': grafana_learned(outlets=['BleepingComputer', 'The Register'])}, 'sightings': {}}
    it = item('Grafana CVE-2026-7999 exploited in attacks', source='SecurityWeek', published=N.at(9))
    stories, _, _ = d.link_stories([it], k, {}, N.at(12), register=reg)
    s = next(s for s in stories if 'CVE-2026-7999' in s['keys'])
    need('GrafanaGhost' not in s['keys'] and s['title'] != 'GrafanaGhost', 'the list\'s id set is not carried either',
         (s['keys'], s['title']))
    need(s['name_conflicts'] and 'neither' in s['name_conflicts'][0], 'the card says so', s['name_conflicts'])


@S.case('catalog: an update item naming a CVE only the register knew reads its KEV record when the fetch failed',
        'P4 code review F5')
def _():
    rec = {'cve': 'CVE-2026-90001', 'vendor': 'Acme', 'product': 'Router', 'date_added': '2026-10-01'}
    reg = {'version': 1, 'sightings': {}, 'learned': {'AcmeBleed': {
        'kind': 'flaw', 'ids': ['CVE-2026-90001'], 'story': 's', 'first_seen': '2026-10-01', 'last_seen': '2026-10-02',
        'taught_by': {}}}}
    first = item('Acme router patch released', source='SecurityWeek', published=N.at(9))
    inp = d.run_inputs([first], [], {}, {'CVE-2026-90001': rec}, [], {}, N.at(12), 1, 1, names=reg)
    pre('CVE-2026-90001' in inp['names_catalog'] and 'CVE-2026-90001' not in inp['catalog'], 'the morning saves it apart')
    later = item('AcmeBleed CVE-2026-90001 exploited', source='The Register', published=N.at(16))
    upd = d.update_inputs(inp, [dict(later, key=d.normalize_url(later['link']))], {'catalog': {}, 'health': []}, N.at(22))
    need('CVE-2026-90001' in d.rules_catalog(upd), 'the rules read its KEV record again', sorted(d.rules_catalog(upd)))


@S.case('hand-off: an id another story already holds is never handed to the phrase story', 'P4 code review F6')
def _():
    prior = _gate_prior()
    prior['cve-2026-55555'] = {'title': 'CVE-2026-55555', 'keys': ['CVE-2026-55555'], 'terms': [], 'kev': [],
                               'first_seen': '2026-11-16T12:00:00+00:00', 'last_seen': '2026-11-17T12:00:00+00:00',
                               'seen': {}, 'learned': []}
    a = item('Silent Gate Cisco router vulnerability now tracked as CVE-2026-55555', source='BleepingComputer',
             published=N.at(10))
    b = item('Silent Gate Cisco flaw CVE-2026-55555 exploited in attacks', source='SecurityWeek', published=N.at(11))
    (stories, _, _), _l = N.link([a, b], names_keys(), prior=prior)
    gate = next((s for s in stories if s['id'] == 'zero-day'), None)
    need(gate is None or not gate['entries'], 'the phrase story takes neither the id nor the items',
         gate and (gate['keys'], [e['item']['title'] for e in gate['entries']]))


# ------------------------------------------- the P4 security re-review's cases

def _owl(outlets):
    return {'kind': 'flaw', 'ids': ['CVE-2026-50000'], 'story': 'cve-2026-50000', 'first_seen': '2026-10-01',
            'first_seen_at': None, 'last_seen': '2026-10-01', 'outlets': outlets,
            'taught_by': {'source': 'The Register', 'date': '2026-10-01', 'link': None,
                          'title': 'OwlShell: Acme Router CVE-2026-50000 flaw exploited', 'how': 'named it beside CVE-2026-50000'}}


@S.case('two outlets: a learned name one outlet gave never binds or titles a card', 'security re-review H1')
def _():
    k = names_keys()
    it = item('Acme Router CVE-2026-50000 patch bypassed', source='SecurityWeek', published=N.at(9))
    one = {'version': 1, 'sightings': {}, 'learned': {'OwlShell': _owl(['The Register'])}}
    stories, _, _ = d.link_stories([it], k, {}, N.at(12), register=one)
    s = next(s for s in stories if 'CVE-2026-50000' in s['keys'])
    need('OwlShell' not in s['keys'] and s['title'] != 'OwlShell', 'one outlet\'s name stays off the card',
         (s['keys'], s['title']))
    two = {'version': 1, 'sightings': {}, 'learned': {'OwlShell': _owl(['BleepingComputer', 'The Register'])}}
    stories, _, _ = d.link_stories([it], k, {}, N.at(12), register=two)
    s = next(s for s in stories if 'CVE-2026-50000' in s['keys'])
    need('OwlShell' in s['keys'], 'two outlets\' name binds', s['keys'])


@S.case('two outlets: a story a learned name is bound to takes no other flaw\'s id through that name',
        'security re-review H1')
def _():
    reg = {'version': 1, 'sightings': {}, 'learned': {'OwlShell': _owl(['BleepingComputer', 'The Register'])}}
    a = item('Acme Router CVE-2026-50000 patch bypassed', source='SecurityWeek', published=N.at(9))
    b = item('OwlShell: new Linux flaw CVE-2026-60000 gives root', source='The Hacker News', published=N.at(10))
    stories, _, _ = d.link_stories([a, b], names_keys(), {}, N.at(12), register=reg)
    both = [s['id'] for s in stories if 'CVE-2026-50000' in s['keys'] and 'CVE-2026-60000' in s['keys']]
    need(not both, 'the two flaws stay on two stories', [(s['id'], s['keys']) for s in stories])


@S.case('two outlets: a product join teaches a story a learned name is bound to no foreign id',
        'security re-review H1')
def _():
    reg = {'version': 1, 'sightings': {}, 'learned': {'OwlShell': _owl(['BleepingComputer', 'The Register'])}}
    prior = {'cve-2026-50000': {'title': 'CVE-2026-50000', 'keys': ['CVE-2026-50000'], 'terms': ['Cisco IOS XE'],
                                'kev': [], 'first_seen': '2026-11-16T12:00:00+00:00',
                                'last_seen': '2026-11-17T12:00:00+00:00', 'seen': {}, 'learned': []}}
    a = item('Cisco IOS XE CVE-2026-50000 patch bypassed', source='SecurityWeek', published=N.at(9))
    b = item('Cisco IOS XE flaw CVE-2026-60000 exploited in attacks', source='The Hacker News', published=N.at(10))
    stories, _, _ = d.link_stories([a, b], names_keys(), copy.deepcopy(prior), N.at(12), register=reg)
    s = next(s for s in stories if 'CVE-2026-50000' in s['keys'])
    pre('OwlShell' in s['keys'], 'the learned name binds', s['keys'])
    need('CVE-2026-60000' not in s['keys'], 'the other flaw\'s id is not taught', s['keys'])


@S.case('quoted keys: two quoted headlines from one outlet make no key', 'security re-review H2')
def _():
    a = item("'Silent Owl' flaw: Cisco router CVE-2026-50000", source='The Register', published=N.at(9))
    b = item("Cisco router CVE-2026-50000 'Silent Owl' bug exploited", source='The Register', published=N.at(10))
    stories, _, _ = d.link_stories([a, b], names_keys(), {}, N.at(12))
    need(not any('Silent Owl' in s['keys'] for s in stories), 'Silent Owl is no key',
         [(s['id'], s['keys']) for s in stories])


@S.case('hand-off: a phrase story naming no vendor, or a phrase the register holds with ids, takes no CVE',
        'security re-review H2')
def _():
    bare = {'zero-day': {'title': 'Zero Day', 'keys': ['Zero Day'], 'terms': [], 'kev': [],
                         'first_seen': '2026-11-16T12:00:00+00:00', 'last_seen': '2026-11-17T12:00:00+00:00',
                         'seen': {}, 'learned': []}}
    a = item('Zero Day CVE-2026-70000 Exploited in Widespread Attacks', source='SecurityWeek', published=N.at(10))
    b = item('Zero Day CVE-2026-70000 under attack, patch now', source='BleepingComputer', published=N.at(11))
    (stories, _, _), _l = N.link([a, b], names_keys(), prior=bare)
    gate = next((s for s in stories if s['id'] == 'zero-day'), None)
    need(gate is None or 'CVE-2026-70000' not in gate['keys'], 'a vendor-less phrase story takes nothing',
         gate and gate['keys'])
    reg = {'version': 1, 'sightings': {}, 'learned': {'Silent Gate': dict(
        _owl(['BleepingComputer', 'SecurityWeek']), ids=['CVE-2026-44444'], story='zero-day', caught='quoted',
        vendors=['cisco'], taught_by={'source': 'The Record', 'date': '2026-11-16', 'link': None,
                                      'title': "Cisco 'Silent Gate' CVE-2026-44444", 'how': 'named it beside CVE-2026-44444'})}}
    a = item('Silent Gate Cisco router vulnerability now tracked as CVE-2026-55555', source='BleepingComputer',
             published=N.at(10))
    b = item('Silent Gate Cisco flaw CVE-2026-55555 exploited in attacks', source='SecurityWeek', published=N.at(11))
    stories, _, _ = d.link_stories([a, b], names_keys(), copy.deepcopy(_gate_prior()), N.at(12), register=reg)
    gate = next((s for s in stories if s['id'] == 'zero-day'), None)
    need(gate is None or 'CVE-2026-55555' not in gate['keys'], 'a phrase the register holds with ids takes no other',
         gate and gate['keys'])


@S.case('sightings: one outlet adds at most NAMES_PER_SOURCE sighted names a run, and long links are dropped',
        'security re-review M2')
def _():
    prior = {}
    for c in ('CVE-2026-50001', 'CVE-2026-50002'):
        prior[c.lower()] = {'title': c, 'keys': [c], 'terms': [], 'kev': [], 'first_seen': '2026-11-16T12:00:00+00:00',
                            'last_seen': '2026-11-17T12:00:00+00:00', 'seen': {}, 'learned': []}
    its = [item('Q%03dShell, R%03dBleed, S%03dGhost: CVE-2026-50001 and CVE-2026-50002 exploited' % (n, n, n),
                source='The Register', published=N.at(9),
                link='https://news.test/%d/' % n + ('x' * 3000 if n == 0 else 'a')) for n in range(40)]
    k = names_keys()
    stories, _, _ = d.link_stories(its, k, copy.deepcopy(prior), N.at(12))
    reg = d.names_state(stories, d.starting_register(None, prior, k), N.at(12), k)
    sight = reg.get('sightings') or {}
    pre(sight, 'the items are sighted at all', [(s['id'], len(s.get('sighted') or [])) for s in stories])
    need(len(sight) <= d.NAMES_PER_SOURCE, 'at most %d names from one outlet' % d.NAMES_PER_SOURCE, len(sight))
    need(all(len(r.get('link') or '') <= d.NAMES_LINK_MAX for rows in sight.values() for r in rows),
         'no saved link is longer than %d' % d.NAMES_LINK_MAX)


# ------------------------------------------- the P4 rechecks' cases

@S.case('two outlets: an outlet naming the name beside another flaw\'s CVE does not count', 'security recheck R1')
def _():
    k = names_keys()
    reg = {'version': 1, 'sightings': {}, 'learned': {'OwlShell': _owl(['The Register'])}}
    b = item('OwlShell: new Linux flaw CVE-2026-60000 gives root', source='The Hacker News', published=N.at(10))
    stories, _, _ = d.link_stories([b], k, {}, N.at(12), register=reg)
    got = d.names_state(stories, reg, N.at(12), k)['learned']['OwlShell']
    need(got.get('outlets') == ['The Register'], 'The Hacker News, printing it beside CVE-2026-60000, is not counted',
         got.get('outlets'))
    c = item('OwlShell flaw CVE-2026-50000 now exploited', source='BleepingComputer', published=N.at(10))
    stories, _, _ = d.link_stories([c], k, {}, N.at(12), register=reg)
    got = d.names_state(stories, reg, N.at(12), k)['learned']['OwlShell']
    need('BleepingComputer' in (got.get('outlets') or []), 'an outlet printing it beside its own CVE is',
         got.get('outlets'))


@S.case('quoted keys: a quoted flaw term such as Zero Day is never a name', 'security recheck R2')
def _():
    a = item("'Zero Day' hits Acme Router CVE-2026-70000", source='The Register', published=N.at(9))
    b = item('Acme Router Zero Day CVE-2026-70000 Exploited In Attacks', source='SecurityWeek', published=N.at(10))
    stories, _, _ = d.link_stories([a, b], names_keys(), {}, N.at(12))
    need(not any('Zero Day' in s['keys'] for s in stories), 'Zero Day is no key',
         [(s['id'], s['keys']) for s in stories])


@S.case('open: a learned flaw name printed beside another flaw\'s CVE opens no story holding it', 'code recheck N1')
def _():
    def coined(n, cve, sid):
        return {'kind': 'flaw', 'ids': [cve], 'story': sid, 'first_seen': '2026-10-01', 'first_seen_at': None,
                'last_seen': '2026-10-01', 'outlets': ['BleepingComputer', 'SecurityWeek'],
                'taught_by': {'source': 'SecurityWeek', 'date': '2026-10-01', 'link': None,
                              'title': '%s: %s' % (n, cve), 'how': 'named it beside %s' % cve}}
    reg = {'version': 1, 'sightings': {}, 'learned': {'Alpha2Shell': coined('Alpha2Shell', 'CVE-2026-70001', 'alpha'),
                                                      'Beta2Shell': coined('Beta2Shell', 'CVE-2026-70002', 'beta')}}
    prior = {'alpha': {'title': 'Alpha2Shell', 'keys': ['CVE-2026-70001', 'Alpha2Shell'], 'terms': [], 'kev': [],
                       'first_seen': '2026-11-16T12:00:00+00:00', 'last_seen': '2026-11-17T12:00:00+00:00',
                       'seen': {}, 'learned': []}}
    it = item('Alpha2Shell, Beta2Shell and CVE-2026-70003 exploited', source='SANS Internet Storm Center',
              published=N.at(9))
    stories, _, _ = d.link_stories([it], names_keys(), copy.deepcopy(prior), N.at(12), register=reg)
    bad = [(s['id'], s['keys']) for s in stories if 'Beta2Shell' in s['keys'] and 'CVE-2026-70003' in s['keys']]
    need(not bad, 'Beta2Shell holds no story with CVE-2026-70003', bad)
    need(any(s['keys'] == ['CVE-2026-70003'] for s in stories), 'CVE-2026-70003 opens its own story',
         [(s['id'], s['keys']) for s in stories])


# ------------------------------------------- the second rechecks' cases

@S.case('two outlets: an id-less headline that joined through the name does not count', 'security recheck R1b')
def _():
    k = names_keys()
    reg = {'version': 1, 'sightings': {}, 'learned': {'OwlShell': _owl(['The Register'])}}
    prior = {'cve-2026-50000': {'title': 'CVE-2026-50000', 'keys': ['CVE-2026-50000', 'OwlShell'], 'terms': [],
                                'kev': [], 'first_seen': '2026-11-16T12:00:00+00:00',
                                'last_seen': '2026-11-17T12:00:00+00:00', 'seen': {}, 'learned': []}}
    b = item('OwlShell Linux flaw lets attackers gain root access', source='BleepingComputer', published=N.at(10))
    stories, _, _ = d.link_stories([b], k, copy.deepcopy(prior), N.at(12), register=reg)
    pre(any('OwlShell' in s['keys'] and s['entries'] for s in stories), 'the headline joins the OwlShell story',
        [(s['id'], s['keys']) for s in stories])
    got = d.names_state(stories, reg, N.at(12), k)['learned']['OwlShell']
    need(got.get('outlets') == ['The Register'], 'BleepingComputer is not counted', got.get('outlets'))


@S.case('two outlets: a plain-words quoted phrase counts only outlets that quote it', 'security recheck R2')
def _():
    k = names_keys()
    a = item("'Patch Tuesday' fixes Microsoft Windows CVE-2026-80000", source='The Register', published=N.at(9))
    b = item('Microsoft Windows Patch Tuesday Fixes Exploited CVE-2026-80000', source='SecurityWeek', published=N.at(10))
    stories, _, _ = d.link_stories([a, b], k, {}, N.at(12))
    reg = d.names_state(stories, d.starting_register(None, {}, k), N.at(12), k)
    e = (reg.get('learned') or {}).get('Patch Tuesday')
    pre(e, 'Patch Tuesday is learned', sorted(reg.get('learned') or {}))
    need(e.get('outlets') == ['The Register'], 'only the quoting outlet counts, so it never binds', e.get('outlets'))


@S.case('open: two learned flaw names beside a foreign CVE open no name-only stories', 'code recheck T1')
def _():
    def coined(n, cve):
        return {'kind': 'flaw', 'ids': [cve], 'story': n.lower(), 'first_seen': '2026-10-01', 'first_seen_at': None,
                'last_seen': '2026-10-01', 'outlets': ['BleepingComputer', 'SecurityWeek'],
                'taught_by': {'source': 'SecurityWeek', 'date': '2026-10-01', 'link': None,
                              'title': '%s: %s' % (n, cve), 'how': 'named it beside %s' % cve}}
    reg = {'version': 1, 'sightings': {}, 'learned': {'Beta2Shell': coined('Beta2Shell', 'CVE-2026-70002'),
                                                      'Gamma2Shell': coined('Gamma2Shell', 'CVE-2026-70004')}}
    it = item('Beta2Shell and Gamma2Shell flaws, CVE-2026-70003 exploited', source='SANS Internet Storm Center',
              published=N.at(9))
    stories, _, _ = d.link_stories([it], names_keys(), {}, N.at(12), register=reg)
    need(sorted(s['id'] for s in stories) == ['cve-2026-70003'], 'only CVE-2026-70003 opens a story',
         [(s['id'], s['keys']) for s in stories])


@S.case('quoted keys: a plural flaw term such as Zero Days is never a name', 'code recheck T2')
def _():
    a = item("'Zero Days' hit Acme Router CVE-2026-71111", source='The Register', published=N.at(9))
    b = item("Acme Router 'Zero Days' CVE-2026-71111 exploited", source='SecurityWeek', published=N.at(10))
    stories, _, _ = d.link_stories([a, b], names_keys(), {}, N.at(12))
    need(not any('Zero Days' in s['keys'] for s in stories), 'Zero Days is no key',
         [(s['id'], s['keys']) for s in stories])


if __name__ == '__main__':
    sys.exit(S.run(sys.argv[1] if len(sys.argv) > 1 else None))
