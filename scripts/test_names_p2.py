#!/usr/bin/env python3
"""Checks for the names build, P2: the seed and the curated bind (spec build step 2,
criteria S2.1 to S2.7, the linking half of S3.5, and the B1 case; plan P2).

Written before the code as names_p2_checks.py (P0) and renamed with it. One check was
narrowed when the seed landed: S2.2 refused any sequel-shaped variant whose base is an
entry, but the source check approved two that spell another entry's name ('Copy Fail 2'
is Dirty Frag, 'Citrix Bleed 3' is CitrixBleed 3); it now refuses a sequel folded into
its own base, the case the spec names. Run it from this folder:

    python test_names_p2.py            # every check
    python test_names_p2.py "seed:"    # the checks whose name holds the text

S2.1 to S2.7 read the real keys.json and fixtures/names/approval.json, which the
approval round writes (spec C3), so before then they fail on the missing fixture. The
bind checks use names_harness's fixture keys and the live prior.

Measured at PR time, not checked here: C1 to C4 (the source check and the approval
round, a separate session), and R2 and R3 on the replay from Nov 2. The existing checks
this PR flips (test_digest.py's WEEK titles 'Google Brotli' and 'Linux Kernel', the
PolyShell check) are updated in the PR with the reason.
"""
import copy, json, os, re, sys
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import names_harness as N  # noqa: E402
from names_harness import d, need, pre, arrange, Suite, item, names_keys, names_of, tag  # noqa: E402

S = Suite('Names build, P2 (the seed and the curated bind)')

SEQUEL = re.compile(r'^(?P<base>.+?) (?:[2-9]|\d\.\d|[Vv]\d)$')
X_SOURCE = re.compile(r'^https?://(?:[\w-]+\.)*(?:x\.com|twitter\.com)/|nitter', re.I)
ORDINARY = ('Reprompt', 'Coruna', 'Miasma', 'Gheist', 'Copy Fail', 'Friendly Fire', 'Rogue Agent', 'FROST')


def seeded(keys):
    """The entries the seed adds: every object entry that is not one of the classics (told by
    name from the frozen list, since P2 gives the classics real sources, plan call 4)."""
    return [e for e in N.object_entries(keys) if not N.is_classic(e['name'])]


@S.case('seed: keys.json holds exactly the approved names, none left out', 'S2.1')
def _():
    a = N.approval()
    for f in ('approved', 'left_out', 'boundary', 'exact'):
        need(isinstance(a.get(f), list) and all(isinstance(n, str) for n in a[f]),
             'approval.json has a %s list of plain names' % f, sorted(a))
    entries = N.object_entries(N.real_keys())
    have = {e['name'] for e in entries}
    missing = [n for n in a['approved'] if n not in have]
    need(not missing, 'every approved name is an entry', missing[:6])
    extra = sorted(e['name'] for e in entries if e['name'] not in set(a['approved'])
                   and not N.is_classic(e['name']))
    need(not extra, 'no seeded entry is outside the approved list', extra[:6])
    out = sorted(have & set(a['left_out']))
    need(not out, 'no left-out name is an entry', out[:6])
    for e in entries:
        if e['name'] in a['approved']:
            need(e.get('kind') in N.KINDS and e.get('source') and 'checked' in e,
                 '%s has a kind, a source and checked' % e['name'], e)


@S.case('seed: names and variants are unique ignoring case; sequels are entries of their own', 'S2.2')
def _():
    entries = N.object_entries(N.real_keys())
    seen = {}
    for e in entries:
        for form in [e['name']] + list(e.get('variants') or []):
            need(form.lower() not in seen, '%r appears once across all entries' % form,
                 (seen.get(form.lower()), e['name']))
            seen[form.lower()] = e['name']
    for e in entries:
        for v in e.get('variants') or []:
            m = SEQUEL.match(v)
            # a sequel folded into its own base is the failure ('Citrix Bleed 2' as a variant
            # of Citrix Bleed); a sequel-shaped spelling of another entry is not ('Copy Fail
            # 2' is Dirty Frag, 'Citrix Bleed 3' is CitrixBleed 3, as the source check found)
            need(not (m and seen.get(m.group('base').lower()) == e['name']),
                 '%r is a sequel, so an entry of its own, not a variant of %s' % (v, e['name']))
    need(len(seeded(N.real_keys())) > 0, 'the seed is in keys.json')


@S.case('seed: every id is a CVE id or an advisory id', 'S2.3')
def _():
    k = N.real_keys()
    entries = N.object_entries(k)
    pats = [p for lbl, p in k['advisory_id_patterns'].items() if not lbl.startswith('_')]
    for e in entries:
        for i in e.get('ids') or []:
            ok = re.fullmatch(r'CVE-\d{4}-\d{4,7}', i) or any(re.fullmatch(p, i, re.I) for p in pats)
            need(ok, '%s: %r is a well-formed CVE or advisory id' % (e['name'], i))
    need(any(e.get('ids') for e in entries), 'the seed carries ids')


@S.case('seed: one headline per seeded name keys that name, never a shorter one', 'S2.4')
def _():
    k = N.real_keys()
    seed = seeded(k)
    need(seed, 'the seed is in keys.json')
    wrong = []
    for e in seed:
        for form in [e['name']] + list(e.get('variants') or []):
            head = ('Researchers detail the %s attack chain' % form if e['kind'] != 'attack'
                    else 'Attackers behind %s hit more victims' % form)
            got = [x for x in d.item_keys(item(head, published=N.at(10)), k) if d.key_kind(x, k) == 'name']
            if e['name'] not in got or any(x != e['name'] and x.lower() in e['name'].lower() for x in got):
                wrong.append((form, got))
    need(not wrong, 'every seeded name and variant is caught under its own name and never a shorter one', wrong[:6])


@S.case('seed: no boundary name (malware, actor, ransomware, tool) is in the seed', 'S2.5')
def _():
    a = N.approval()
    have = {e['name'].lower() for e in N.object_entries(N.real_keys())}
    hit = sorted(n for n in a.get('boundary') or [] if n.lower() in have)
    need(not hit, 'none of the look-back\'s boundary names is an entry', hit)
    need(a.get('boundary'), 'approval.json lists the boundary names')


@S.case('seed: keys.json passes the showcase scan, and no source is on X or Nitter', 'S2.6')
def _():
    entries = N.object_entries(N.real_keys())
    for e in entries:
        src = e.get('source')
        need(isinstance(src, str) and src, '%s has a source' % e['name'], src)
        need(not X_SOURCE.search(src), '%s: the source is not an x.com or Nitter address' % e['name'], src)
    with open(N.REAL_KEYS_PATH, encoding='utf-8') as f:
        text = f.read()
    flt = N.showcase.Filter(N.showcase.load_feeds())
    need(flt.scan_text(text) == [], "showcase's scan_text finds no private-feed marker in keys.json",
         flt.scan_text(text)[:5])


@S.case('seed: names that are ordinary words or places carry case: exact', 'S2.7')
def _():
    a = N.approval()
    entries = {e['name']: e for e in N.object_entries(N.real_keys())}
    for n in a.get('exact') or []:
        need(n in entries, '%s, marked as an ordinary word, is an entry' % n)
    for n in list(a.get('exact') or []) + [x for x in ORDINARY if x in entries]:
        need(entries[n].get('case') == 'exact', '%s carries case: exact' % n, entries[n])
    need(a.get('exact'), 'approval.json lists the names the check marked as ordinary words')


@S.case('bind: a curated flaw name binds to the story holding its ids, with a Known as line', 'S3.5')
def _():
    with N.NamesSandbox(prior=N.LIVE_PRIOR) as sb:
        data = N.names_morning(sb)
        saved = sb.stories()
        kernel = saved.get('cve-2026-46300') or {}
        pre(kernel.get('last_seen', '').startswith(N.DAY), 'the Linux Kernel story has items today', kernel.get('last_seen'))
        need('Fragnesia' in kernel.get('keys', []), 'the Linux Kernel story holds Fragnesia although no item names it',
             kernel.get('keys'))
        want = "Known as Fragnesia: named by William Bowling (Zellic), May 13 (from the analyst's names list)"
        _, card = next(((ln, c) for ln, c in N.H.all_cards(data) if c['id'] == 'cve-2026-46300'), (None, None))
        pre(card is not None, 'the Linux Kernel story is a card today (two items)')
        need(card.get('known_as') == want, "the card's known_as line reads %r" % want, card.get('known_as'))
        need('Fragnesia' not in card['aliases'], 'and Also called does not repeat it', card['aliases'])
        # since the first-run check (2026-11-29) the page prints it under the chips with
        # 'Known as' as a muted label, so the words after the label are what to find
        shown = want[len('Known as '):]
        need('<span class="lbl">Known as </span>' + shown.replace("'", '&#x27;') in sb.page(),
             'the daily page prints it on the card')


@S.case('bind: a curated name is taught only to a story holding all its ids; an attack name never', 'S3.5, plan P2')
def _():
    k = names_keys()
    items = [item('Citrix NetScaler CVE-2026-7006 flaw patched', published=N.at(8)),
             item('Citrix Bleed returns? NetScaler CVE-2026-7006 exploited in attacks', source='SecurityWeek',
                  published=N.at(9)),
             item('Cisco CVE-2026-20127 zero-day exploited in attacks', source='BleepingComputer', published=N.at(8, 30)),
             item("Volt Typhoon used 'Silent Train' network to exploit Cisco CVE-2026-20127", source='The Hacker News',
                  published=N.at(9, 30)),
             item('Linux Kernel CVE-2026-46300 exploited to root servers', source='BleepingComputer',
                  published=N.at(10, 30))]
    (stories, _, _), legacy = N.link(items, k, N.LIVE_PRIOR)
    nets = N.story_with(stories, 'CVE-2026-7006') or {'keys': []}
    need(not {'Citrix Bleed', N.CITRIX_BLEED_CVE} & set(nets['keys']),
         'the NetScaler CVE-2026-7006 story does not learn Citrix Bleed, whose id it does not hold%s' % tag(legacy),
         nets['keys'])
    cisco = N.story_with(stories, N.CISCO_CVE) or {'keys': []}
    need('Silent Train' not in cisco['keys'], 'the Cisco story never learns the attack name Silent Train%s'
         % tag(legacy), cisco['keys'])
    kernel = N.story_with(stories, N.KERNEL_CVE) or {'keys': []}
    need('Fragnesia' in kernel['keys'], 'the Linux Kernel story, active today, holds Fragnesia%s' % tag(legacy),
         kernel['keys'])


@S.case('B1: an item naming Fragnesia and PHP2Shell sits with both and teaches neither', 'S3.5, B1')
def _():
    k = names_keys()
    pan = item('Palo Alto Networks Patches Fragnesia Flaw Used to Root Firewalls',
               'Palo Alto fixed the Fragnesia flaw in PAN-OS firewalls, which attackers chained after PHP2Shell.',
               source='SecurityWeek', link='https://sw.test/pan-fragnesia', published=N.at(12))
    items = [item('Linux Kernel CVE-2026-46300 exploited to root servers', source='BleepingComputer',
                  published=N.at(10, 30)), pan]
    (stories, _, _), legacy = N.link(items, k, N.LIVE_PRIOR)
    php = N.story_with(stories, 'PHP2Shell') or {'keys': [], 'id': None}
    kernel = N.story_with(stories, N.KERNEL_CVE) or {'keys': [], 'id': None}
    need('Fragnesia' not in php['keys'], 'the PHP2Shell story does not learn Fragnesia%s' % tag(legacy), php['keys'])
    need('PHP2Shell' not in kernel['keys'], 'the Linux Kernel story does not learn PHP2Shell%s' % tag(legacy),
         kernel['keys'])
    need(N.homes(stories, pan['link']) == N.story_ids(php['id'], kernel['id']),
         'the item sits on both the PHP2Shell and the Fragnesia story%s' % tag(legacy), N.homes(stories, pan['link']))


# The review round of P2 (2026-11-25): the code and security reviewers found outside items
# could still put a listed name on the wrong story, and the analyst chose to pull P5's two
# guards (S4.5 and S4.6) into P2; the UI review found a bound name titling a card about
# other flaws, and the analyst chose to title by the name only when a card item names it.

def kinds(stories, *ks):
    """The stories holding every one of ks together."""
    return [s['id'] for s in stories if all(k.lower() in [x.lower() for x in s['keys']] for k in ks)]


@S.case('review: a name item read first opens no story with a CVE its entry does not list', 'code H1, security M2')
def _():
    k = names_keys()
    cb = item('Citrix Bleed returns? NetScaler CVE-2026-7006 exploited in attacks', source='SecurityWeek',
              published=N.at(9))
    (stories, _, _), _ = N.link([cb], k, {})
    need(not kinds(stories, 'Citrix Bleed', 'CVE-2026-7006'), 'no story holds both Citrix Bleed and CVE-2026-7006',
         [s['keys'] for s in stories])
    need(N.story_with(stories, 'CVE-2026-7006'), 'CVE-2026-7006 has a story of its own', [s['keys'] for s in stories])
    st = item("Volt Typhoon used 'Silent Train' network to exploit Cisco CVE-2026-20127", source='The Hacker News',
              published=N.at(8))
    cisco = item('Cisco CVE-2026-20127 zero-day exploited in attacks', source='BleepingComputer', published=N.at(9))
    for order in ([st, cisco], [dict(st, published=N.at(10))] + [cisco]):
        (stories, _, _), _ = N.link(order, k, {})
        need(not kinds(stories, 'Silent Train', N.CISCO_CVE), 'the attack name and the Cisco CVE share no story, '
             'whichever headline comes first', [s['keys'] for s in stories])


@S.case('review: a name join teaches no CVE its entry does not list, whatever else arrives', 'code H2, S4.6')
def _():
    k = names_keys()
    late = item('New Linux privilege escalation CVE-2026-55555 disclosed weeks after Fragnesia',
                source='SecurityWeek', link='https://sw.test/after-fragnesia', published=N.at(10))
    poc = item('CVE-2026-55555 PoC released', source='Outlet P', published=N.at(11))
    for extra in ([], [poc]):
        (stories, _, _), _ = N.link([late] + extra, k, N.LIVE_PRIOR)
        kernel = N.story_with(stories, N.KERNEL_CVE) or {'keys': [], 'id': None}
        other = N.story_with(stories, 'CVE-2026-55555') or {'keys': [], 'id': None}
        need('CVE-2026-55555' not in kernel['keys'], 'the Fragnesia story does not learn CVE-2026-55555 (%d more items)'
             % len(extra), kernel['keys'])
        need(N.homes(stories, late['link']) == N.story_ids(kernel['id'], other['id']),
             'the item sits on the Fragnesia story and on CVE-2026-55555\'s own', N.homes(stories, late['link']))
    trio = [item("Hackers exploit zero-days using 'Silent Train' network", source='The Hacker News', published=N.at(8)),
            item('Silent Train network used again to exploit edge devices', source='BleepingComputer', published=N.at(9)),
            item('Silent Train operators add Juniper CVE-2026-5555 to their kit', source='SecurityWeek',
                 published=N.at(10))]
    (stories, _, _), _ = N.link(trio, k, {})
    need(not kinds(stories, 'Silent Train', 'CVE-2026-5555'), 'the Silent Train story learns no CVE',
         [s['keys'] for s in stories])


@S.case("review: an item cannot hand an unrelated story a listed name's id, or the name through it", 'security M1')
def _():
    k = names_keys()
    acme = item('Acme Gateway CVE-2026-7777 flaw exploited', source='Outlet A', published=N.at(8))
    for head in ('Attacks hit CVE-2023-4966 and CVE-2026-7777', 'Citrix Bleed CVE-2023-4966 and CVE-2026-7777 exploited'):
        (stories, _, _), _ = N.link([acme, item(head, source='Outlet B', published=N.at(9))], k, {})
        s = N.story_with(stories, 'CVE-2026-7777') or {'keys': [], 'title': ''}
        need(not {'Citrix Bleed', N.CITRIX_BLEED_CVE} & set(s['keys']) and s['title'] != 'Citrix Bleed',
             'the CVE-2026-7777 story takes neither Citrix Bleed nor its id from %r' % head, (s['title'], s['keys']))


@S.case('review: a name the list bound follows the list on the next day, not the saved state', 'code M1')
def _():
    k = names_keys()
    day1 = [item('Linux Kernel CVE-2026-46300 exploited to root servers', source='BleepingComputer', published=N.at(9))]
    (s1, _, _), _ = N.link(day1, k, {})
    saved = d.story_state(s1, {}, N.at(12), k)
    rec = next(r for r in saved.values() if N.KERNEL_CVE in r['keys'])
    need('Fragnesia' in rec['keys'] and rec.get('bound') == ['Fragnesia'], 'day 1 saves Fragnesia, marked as bound', rec)
    moved = names_keys(drop=('Fragnesia',), extra=[dict(N.FRAGNESIA, ids=['CVE-2026-77777'])])
    day2 = [item('Linux CVE-2026-77777 exploited in attacks', source='Outlet A', published=N.at(9) + timedelta(days=1)),
            item('Fragnesia attacks continue on Linux servers', source='Outlet B',
                 published=N.at(10) + timedelta(days=1))]
    (s2, _, _), _ = N.link(day2, moved, saved, now=N.at(12) + timedelta(days=1))
    old = N.story_with(s2, N.KERNEL_CVE)
    new = N.story_with(s2, 'CVE-2026-77777') or {'keys': []}
    need(old is None or 'Fragnesia' not in old['keys'], 'the CVE-2026-46300 story no longer holds Fragnesia',
         old and old['keys'])
    need('Fragnesia' in new['keys'], 'the CVE-2026-77777 story holds it now', new['keys'])
    (s3, _, _), _ = N.link(day2[1:], names_keys(drop=('Fragnesia',)), saved, now=N.at(12) + timedelta(days=1))
    need(not any(N.KERNEL_CVE in s['keys'] and 'Fragnesia' in s['keys'] for s in s3),
         'with Fragnesia off the list, no story holds it beside CVE-2026-46300', [s['keys'] for s in s3])


@S.case("review: a bound name titles the card only when an item names it or carries its CVE", 'UI H1')
def _():
    k = names_keys()
    kvm = item('Linux Kernel KVM flaw lets guest VMs read host memory', 'A new Linux Kernel flaw affects AMD hosts.',
               source='The Hacker News', published=N.at(9))
    (stories, _, _), _ = N.link([kvm], k, N.LIVE_PRIOR)
    s = N.story_with(stories, N.KERNEL_CVE) or {'title': None, 'keys': []}
    pre(any(e['item']['title'] == kvm['title'] for e in s.get('entries', [])), 'the KVM item joins by the product')
    need('Fragnesia' in s['keys'] and s['title'] == 'Linux Kernel', 'the story holds Fragnesia but keeps its product '
         'title over a KVM headline', (s['title'], s['keys']))
    need(d.known_as_line(s, k, N.at(12)).startswith('Known as Fragnesia: '), 'its card still says it is known as Fragnesia')
    named = item('Linux Kernel CVE-2026-46300 exploited to root servers', source='BleepingComputer', published=N.at(10))
    (stories, _, _), _ = N.link([kvm, named], k, N.LIVE_PRIOR)
    need((N.story_with(stories, N.KERNEL_CVE) or {}).get('title') == 'Fragnesia',
         'with an item carrying CVE-2026-46300 the card is titled Fragnesia')


@S.case('review: the Known as line sits under the chips, labeled, before the summary and notes',
        'UI L3; first-run check M3, 2026-11-29')
def _():
    # The first-run check's UI review (2026-11-28)
    # found the line 235 to 600 px down the card, after an AI summary that on Nov 20 named
    # another flaw; the analyst chose the 'Also called' slot under the chips.
    card = {'id': 'x', 'title': 'Zed', 'status': 'new', 'kev': '', 'ids': ['CVE-2026-5001'], 'aliases': [],
            'counts': '2 items', 'since': '', 'evidence': ['Reported as exploited by A.'], 'learned': [], 'items': [],
            'summary': {'sentences': [{'text': 'Zed is a flaw.', 'source': 'A', 'date': 'May 3',
                                       'link': 'https://a.test/x'}]},
            'known_as': "Known as Zed: named by A <Lab>, May 3 (from the analyst's names list)"}
    html = N.issue.card(card)
    line = ('<p class="aliases known-as"><span class="lbl">Known as </span>Zed: named by A &lt;Lab&gt;, May 3 '
            '(from the analyst&#x27;s names list).</p>')
    need(line in html, 'the line is labeled like Also called, escaped, with a closing period', html[:900])
    at = html.find(line)
    need(0 <= at < html.find('<ul class="why">'), 'it comes before the grey notes', html[:900])
    need(html.find('</div>', html.find('<div class="chips">')) < at, 'and after the chips', html[:900])
    summary_at = html.find('Zed is a flaw')
    need(summary_at > 0 and at < summary_at, 'and before the AI summary', html[:900])
    need('<li>Known as' not in html, 'and is no longer a grey note', html[:900])
    two = dict(card, known_as="Known as Zed (from the analyst's names list); Known as Yip (from the analyst's names list)")
    need('<span class="lbl">Known as </span>Zed (from the analyst&#x27;s names list); '
         '<span class="lbl">Known as </span>Yip' in N.issue.card(two), 'a second name gets its own muted label')
    both = N.issue.card(dict(card, aliases=['Zee']))
    need(both.find('known-as') < both.find('Also called') < both.find('Zed is a flaw'),
         'Also called follows Known as, both before the summary', both[:900])


@S.case('first-run check H1: a card prints a linked-to-this-story line only for a key the story holds',
        'first-run check H1, 2026-11-29')
def _():
    # The clean-up on load takes CVE-2026-123039 off PHP2Shell, but while no story with an
    # item that day holds it, its KEV listing goes back with its learned record (the orphan
    # hand-back, so the next run tries again). The card printed 'CVE-2026-123039 linked to
    # this story' beside a page saying the CVE was on no story.
    pr = copy.deepcopy(N.LIVE_PRIOR)
    php = pr['cve-2026-109618']
    php['keys'] += ['CVE-2026-123039']
    php['learned'] = list(php.get('learned', [])) + [
        {'key': 'CVE-2026-123039', 'source': 'SecurityWeek', 'date': '2026-11-13', 'via': 'key', 'match': 'PHP2Shell',
         'title': 'PHP2Shell Exploited in Destructive Check Point Gateway Attacks'}]
    php['kev'] = list(php.get('kev', [])) + [N.kev_rec('CVE-2026-123039', 'Check Point', 'Multiple Products',
                                                        '2026-11-13', 'Check Point Multiple Products Flaw')]
    its = [item('PHP CVE-2026-109618 exploited again', source='Outlet B', published=N.at(9))]
    (stories, _, _), _ = N.link(its, names_keys(), pr)
    s = N.story_with(stories, 'CVE-2026-109618') or {'keys': [], 'learned_before': [], 'learned': []}
    need('CVE-2026-123039' not in s['keys'], 'the stray id is off the story', s['keys'])
    need(any(l.get('key') == 'CVE-2026-123039' for l in s['learned_before']),
         'its learned record came back with the orphaned listing (the setting this check is about)',
         s['learned_before'])
    lines = d.card_learned(s)
    need(not any('CVE-2026-123039' in x for x in lines), 'the card prints no line for it', lines)


@S.case('self-review: a product-titled card does not repeat its Known as name as Also called', 'self-review, 2026-11-29')
def _():
    # With Known as moved under the chips, a card titled Linux Kernel that holds Fragnesia
    # would print 'Known as Fragnesia: ...' and then 'Also called Fragnesia', the same name
    # twice and the second time with no source.
    k = names_keys()
    kvm = item('Linux Kernel KVM flaw lets guest VMs read host memory', 'A new Linux Kernel flaw affects AMD hosts.',
               source='The Hacker News', published=N.at(9))
    (stories, _, _), _ = N.link([kvm], k, N.LIVE_PRIOR)
    s = N.story_with(stories, N.KERNEL_CVE) or {'title': None, 'keys': []}
    pre(s['title'] == 'Linux Kernel' and 'Fragnesia' in s['keys'], 'the story keeps its product title', s.get('keys'))
    need('Fragnesia' not in d.card_aliases(s, k), 'Also called leaves out the name Known as gives', d.card_aliases(s, k))
    other = dict(s, keys=s['keys'] + ['NotListedName'])
    pre(d.key_kind('NotListedName', k) == 'name', 'an unlisted coined name is a name key')
    need('NotListedName' in d.card_aliases(other, k), 'a name Known as does not cover still shows',
         d.card_aliases(other, k))
    titled = dict(s, title='Fragnesia')
    need(d.card_aliases(titled, k) == [], 'and the title itself never shows as Also called', d.card_aliases(titled, k))


def h1_prior(added='2026-11-13', product='Multiple Products'):
    """LIVE_PRIOR with Check Point CVE-2026-123039 learned onto PHP2Shell through the name,
    with its KEV listing, as the live story held it before P2."""
    pr = copy.deepcopy(N.LIVE_PRIOR)
    php = pr['cve-2026-109618']
    php['keys'] += ['CVE-2026-123039']
    php['learned'] = list(php.get('learned', [])) + [
        {'key': 'CVE-2026-123039', 'source': 'SecurityWeek', 'date': '2026-11-13', 'via': 'key', 'match': 'PHP2Shell',
         'title': 'PHP2Shell Exploited in Destructive Check Point Gateway Attacks'}]
    php['kev'] = list(php.get('kev', [])) + [N.kev_rec('CVE-2026-123039', 'Check Point', product,
                                                        added, 'Check Point %s Flaw' % product)]
    return pr


@S.case('review M1: a handed-back KEV listing is parked, not read as the story\'s own, and saved for the next run',
        'code review M1 / security L1 of the first-run follow-up, 2026-11-29')
def _():
    # While no story with an item holds the dropped CVE, its listing went back into the old
    # story's kev, where the KEV chip date (back-dated: 'Jan 2'), the priority marker's
    # texts ('Check Point Multiple Products' on a PHP story) and the title could read it.
    k = names_keys()
    pr = h1_prior(added='2026-01-02')
    its = [item('PHP CVE-2026-109618 exploited again', source='Outlet B', published=N.at(9))]
    (stories, _, _), _ = N.link(its, k, pr)
    s = N.story_with(stories, 'CVE-2026-109618') or {'kev': [], 'keys': []}
    need(not any(x['cve'] == 'CVE-2026-123039' for x in s['kev']), 'the stray listing is not in the story\'s kev',
         [x['cve'] for x in s['kev']])
    need(any(x['cve'] == 'CVE-2026-123039' for x in s.get('kev_parked', [])), 'it is parked beside it', s.get('kev_parked'))
    need('Jan 2' not in d.kev_chip_date(s, k), 'the KEV chip does not take the stray listing\'s date',
         d.kev_chip_date(s, k))
    need(not any('Check Point' in t for t in d.priority_texts(s, {}, k)), 'nor do the marker\'s texts',
         d.priority_texts(s, {}, k))
    with N.offline_paths():
        saved = d.story_state(stories, copy.deepcopy(pr), N.T_FIRST, k)
    rec = saved['cve-2026-109618']
    need(any(x['cve'] == 'CVE-2026-123039' for x in rec['kev']), 'the saved story keeps it, so the next run tries again',
         [x['cve'] for x in rec['kev']])
    # the next day, still with no story taking the CVE
    (stories2, _, _), _ = N.link([item('PHP CVE-2026-109618 patched by distros', source='Outlet C',
                                       published=N.at(9) + timedelta(days=1))], k, saved,
                                 now=N.T_FIRST + timedelta(days=1))
    s2 = N.story_with(stories2, 'CVE-2026-109618') or {'kev': [], 'keys': [], 'learned_before': [], 'learned': []}
    need(not any(x['cve'] == 'CVE-2026-123039' for x in s2['kev']), 'next day: still parked, not the story\'s own',
         [x['cve'] for x in s2['kev']])
    recs = [l for l in s2['learned_before'] + s2['learned'] if l.get('key') == 'CVE-2026-123039']
    need(len(recs) == 1, 'next day: its learned record is kept once, not doubled', recs)
    need(not any('CVE-2026-123039' in x for x in d.card_learned(s2)), 'next day: still no linked line',
         d.card_learned(s2))


@S.case('review M1 recheck: a parked listing stays parked after the names list loses the name that dropped it',
        'code recheck of 4289c78, medium, 2026-11-29')
def _():
    # The saved story keeps the parked listing inside kev; the next load parked it again only
    # because the learned record was still a forbidden route. With PHP2Shell taken off the
    # list, nothing dropped CVE-2026-123039, and its listing loaded as the story's own.
    k = names_keys()
    pr = h1_prior(added='2026-01-02')
    (stories, _, _), _ = N.link([item('PHP CVE-2026-109618 exploited again', source='Outlet B', published=N.at(9))],
                                k, pr)
    with N.offline_paths():
        saved = d.story_state(stories, copy.deepcopy(pr), N.T_FIRST, k)
    k2 = names_keys(drop=('PHP2Shell',))
    (stories2, _, _), _ = N.link([item('PHP CVE-2026-109618 patched by distros', source='Outlet C',
                                       published=N.at(9) + timedelta(days=1))], k2, saved,
                                 now=N.T_FIRST + timedelta(days=1))
    s2 = N.story_with(stories2, 'CVE-2026-109618') or {'kev': [], 'keys': []}
    pre('CVE-2026-123039' not in s2['keys'], 'the story does not hold the CVE', s2['keys'])
    need(not any(x['cve'] == 'CVE-2026-123039' for x in s2['kev']), 'its listing is not read as the story\'s own',
         [x['cve'] for x in s2['kev']])
    need('Jan 2' not in d.kev_chip_date(s2, k2), 'so the chip keeps the story\'s own date', d.kev_chip_date(s2, k2))
    need(not any('Check Point' in t for t in d.priority_texts(s2, {}, k2)), 'and the marker texts leave it out',
         d.priority_texts(s2, {}, k2))
    recs = [l for l in s2['learned_before'] + s2['learned'] if l.get('key') == 'CVE-2026-123039']
    need(len(recs) == 1, 'its learned record is kept once, not doubled by the hand-back', recs)
    with N.offline_paths():
        saved2 = d.story_state(stories2, saved, N.T_FIRST + timedelta(days=1), k2)
    need(any(x['cve'] == 'CVE-2026-123039' for x in saved2['cve-2026-109618']['kev']),
         'and it is still saved, to be handed on', [x['cve'] for x in saved2['cve-2026-109618']['kev']])


@S.case('review M1 recheck, low: readers of the saved record take only the story\'s own listings',
        'code recheck of 4289c78, low, 2026-11-29')
def _():
    k = names_keys()
    # a specific product: the roll-up rule ignores generic product words such as 'Multiple Products'
    pr = h1_prior(product='Quantum Security Gateways')
    (stories, _, _), _ = N.link([item('PHP CVE-2026-109618 exploited again', source='Outlet B', published=N.at(9))],
                                k, pr)
    roll = item('Check Point Quantum gateways patch round-up fixes 12 flaws', source='Outlet R', published=N.at(10))
    with N.offline_paths():
        saved = d.story_state(stories, copy.deepcopy(pr), N.T_FIRST, k, rollups=[roll])
    rec = saved['cve-2026-109618']
    pre(any(x['cve'] == 'CVE-2026-123039' for x in rec['kev']), 'the saved record carries the parked listing')
    pre(d.rollup_names_kev(roll['title'], next(x for x in rec['kev'] if x['cve'] == 'CVE-2026-123039')),
        'the roll-up headline names the parked listing')
    need([x['cve'] for x in d.held_kev(rec)] == [x['cve'] for x in rec['kev'] if x['cve'] != 'CVE-2026-123039'],
         'held_kev leaves the parked listing out', d.held_kev(rec))
    need(roll['key'] not in (rec.get('rollups') or {}), 'a Check Point roll-up is not filed under PHP2Shell',
         rec.get('rollups'))


@S.case('first-run check H1: a learned key the story still holds keeps its line', 'first-run check H1, 2026-11-29')
def _():
    rec = {'key': 'PHP2Shell', 'source': 'The Hacker News', 'date': '2026-10-27', 'via': 'key',
           'match': 'CVE-2026-109618', 'title': 'CISA Confirms Active Exploitation of Two PHP2Shell Flaws'}
    gone = dict(rec, key='CVE-2026-123039', match='PHP2Shell')
    s = {'keys': ['CVE-2026-109618', 'php2shell'], 'learned_before': [rec, gone], 'learned': []}
    need(d.card_learned(s) == [d.learned_line(rec)], 'one line, for the held key, matched in any case',
         d.card_learned(s))
    need(d.card_learned({'keys': ['CVE-2026-1'], 'learned_before': [], 'learned': [dict(rec, key='CVE-2026-1')]})
         == [d.learned_line(dict(rec, key='CVE-2026-1'))], "this run's learned records count too")


@S.case('review: check_keys refuses a named_by, first_named or source of the wrong shape', 'security L2')
def _():
    for bad, field in ((dict(N.FRAGNESIA, named_by=3), 'named_by'), (dict(N.FRAGNESIA, first_named='May 2026'),
                       'first_named'), (dict(N.FRAGNESIA, source='javascript://x'), 'source')):
        k = names_keys(drop=('Fragnesia',), extra=[bad])
        need(any(field in p for p in d.check_keys(k)), 'check_keys names a bad %s' % field, d.check_keys(k))
    need(d.check_keys(names_keys(extra=[dict(N.entry('Zed', 'flaw', ['CVE-2026-5003']), first_named='2025-12')])) == [],
         'a month alone is a good first_named')


# The re-plan of 2026-11-25 (the rules for listed names): the second review
# round found routes the named cases above held fixed (a coined name, a name with several
# ids, which headline comes first, the prior). The rules are stated there as properties
# P1 to P6 of what link_stories returns; the grid below asserts them over every pair of
# items in both orders under both priors, and the named cases after it keep each reviewer
# probe readable on its own.

DIRTY_IDS = ['CVE-2026-43284', 'CVE-2026-43500']
DIRTY = N.entry('Dirty Frag', 'flaw', DIRTY_IDS, vendor_product='Linux kernel')
PLEX_IDS = ['CVE-2026-96652', 'CVE-2026-96654', 'CVE-2026-96655', 'CVE-2026-96656']
PLEX = N.entry('Plex2Shell', 'flaw', PLEX_IDS, vendor_product='Plex Media Server')


def rules_keys():
    return names_keys(extra=[DIRTY, PLEX])


def ids_of(keys_, ks):
    return {k.upper() for k in ks if d.key_kind(k, keys_) in ('cve', 'id')}


def rule_breaks(stories, items, keys_, prior):
    """The properties of the rules page broken by one run, as text ([] when none)."""
    out = []
    held = {s['id']: {k.lower() for k in s['keys']} for s in stories}
    # keys a saved story already held are its own, except those it learned: since the
    # fourth round those are checked again on load (code recheck M-A)
    pre_held = {sid: {k.lower() for k in r.get('keys', [])} - {l['key'].lower() for l in r.get('learned', [])}
                for sid, r in (prior or {}).items()}
    item_ks = [d.item_keys(it, keys_) for it in items]
    for e in d.name_entries(keys_):
        name, ids = e['name'].lower(), {i.lower() for i in e.get('ids') or []}
        homes = [s for s in stories if name in held[s['id']]]
        if e['kind'] == 'attack':
            for s in homes:
                if ids_of(keys_, s['keys']):
                    out.append('P1: attack story %s holds ids %s' % (s['id'], sorted(ids_of(keys_, s['keys']))))
            continue
        if not ids:
            continue
        if len(homes) > 1:
            out.append('P2: %s held by %s' % (e['name'], [s['id'] for s in homes]))
        for it, ks in zip(items, item_ks):
            low = {k.lower() for k in ks}
            if name in low:
                for i in ids & low:
                    with_i = [s['id'] for s in stories if i in held[s['id']]]
                    if [s['id'] for s in homes] != with_i:
                        out.append('P2: %r printed %s beside %s, but they sit in %s and %s'
                                   % (it['title'], e['name'], i.upper(), [s['id'] for s in homes], with_i))
        for s in homes:
            for f in ids_of(keys_, s['keys']) - {i.upper() for i in ids}:
                if f.lower() in pre_held.get(s['id'], set()):
                    continue
                own = (held[s['id']] - {f.lower()}) & {k.lower() for k in s['keys'] if d.key_kind(k, keys_) in ('cve', 'id')}
                if not any(f.lower() in {k.lower() for k in ks} and own & {k.lower() for k in ks} for ks in item_ks):
                    out.append('P3: %s holds foreign %s with no item printing it beside the story\'s own id'
                               % (s['id'], f))
        if not homes:
            with_ids = [s for s in stories if ids & held[s['id']]]
            if len(with_ids) == 1:
                out.append('P5: %s holds %s\'s ids alone, yet not the name' % (with_ids[0]['id'], e['name']))
        for s in homes:
            ka = d.known_as_line(s, keys_, N.at(12))
            want = bool(ids & held[s['id']])
            if want != ('Known as %s' % e['name'] in ka):
                out.append('P6: %s holds %s%s ids, but its Known as line is %r'
                           % (s['id'], e['name'], ' and some of its' if want else ' and none of its', ka))
    for s in stories:
        for l in s['learned']:
            m = d.name_entry(l['match'], keys_) if l['via'] == 'key' and d.key_kind(l['match'], keys_) == 'name' else None
            if not m or not (m['kind'] == 'attack' or m.get('ids')):
                continue
            src = next((ks for it, ks in zip(items, item_ks) if it['title'] == l['title']), [])
            taught = {x['key'].lower() for x in s['learned'] if x['title'] == l['title']}
            other = [k for k in src if k.lower() not in taught and k.lower() in held[s['id']]
                     and not (d.key_kind(k, keys_) == 'name' and (d.name_entry(k, keys_) or {}).get('ids') is not None
                              and d.name_entry(k, keys_) and (d.name_entry(k, keys_)['kind'] == 'attack'
                                                              or d.name_entry(k, keys_).get('ids')))]
            if other:
                continue
            ok = (m['kind'] != 'attack' and (l['key'].upper() in {i.upper() for i in m['ids']}
                                             or (d.key_kind(l['key'], keys_) == 'name' and d.name_entry(l['key'], keys_))))
            if not ok:
                out.append('P4: %s learned %s from %r, joined by %s alone' % (s['id'], l['key'], l['title'], l['match']))
    return out


# name kinds: a listed single-id flaw, a listed two-id flaw, a listed attack, a coined name,
# a coined name beside a listed one in the same headline, and none
GRID_NAMES = {
    'fragnesia': ('Fragnesia', [N.KERNEL_CVE], ''),
    'dirty': ('Dirty Frag', DIRTY_IDS, ''),
    'attack': ('Silent Train', [N.CISCO_CVE], ''),
    'coined': ('Pipe2Shell', ['CVE-2026-55501'], ''),
    'mixed': ('Pipe2Shell', ['CVE-2026-55501'], ', weeks after Fragnesia'),
    'none': (None, [N.KERNEL_CVE, 'CVE-2026-43500'], ''),
    # added after the third review round (the stop rule: the grid gains the missing axis):
    # a headline carrying the live kernel story's KEV term, and CISA KEV entries for the
    # Linux kernel, all added the same day (security recheck M2, code recheck N1)
    'product': ('Linux Kernel', [N.KERNEL_CVE], ''),
    'kev': (None, [N.KERNEL_CVE], ''),
}
# id sets: the name's own, a foreign one, both, none, another listed name's id (Citrix
# Bleed's), that beside a foreign one, and the live listed story's id (Fragnesia's
# CVE-2026-46300, security recheck M1: a coined name taught there, then beside a foreign id)
GRID_IDS = ('own', 'foreign', 'both', 'none', 'listed', 'listed+foreign', 'live')


def grid_item(kind, ids_choice, slot, when):
    """The items for one grid cell: a list, empty for none."""
    name, own, tail = GRID_NAMES[kind]
    mine = [own[slot % len(own)]]
    foreign = ['CVE-2026-7770%d' % slot]
    ids = {'own': mine, 'foreign': foreign, 'both': mine + foreign, 'none': [], 'listed': [N.CITRIX_BLEED_CVE],
           'listed+foreign': [N.CITRIX_BLEED_CVE] + foreign, 'live': [N.KERNEL_CVE]}[ids_choice]
    if not name and not ids:
        return []
    if kind == 'kev':
        return [it for c in ids for it in N.kev_item(c, 'Linux', 'Kernel', '2026-11-18', now=when)]
    if kind == 'attack':
        head = 'Hackers used the %s network to exploit %s' % (name, ' and '.join(ids)) if ids else \
            'Hackers used the %s network again' % name
    else:
        head = ' '.join(x for x in (name, 'flaw', ' and '.join(ids), 'exploited in attacks') if x) + tail
    return [item(head, source='Outlet %d' % slot, link='https://grid.test/%d/%s/%s' % (slot, kind, ids_choice),
                 published=when)]


@S.case('rules: every pair of items, in both orders and under both priors, keeps P1 to P6', 'rules page')
def _():
    k = rules_keys()
    kinds_ = [(n, c) for n in GRID_NAMES for c in GRID_IDS]
    breaks, runs = [], 0
    for a in kinds_:
        for b in kinds_:
            for prior in ({}, N.LIVE_PRIOR):
                its = grid_item(*a, 0, N.at(8)) + grid_item(*b, 1, N.at(9))
                if not its:
                    continue
                (stories, _, _), _ = N.link(its, k, prior)
                runs += 1
                for br in rule_breaks(stories, its, k, prior):
                    breaks.append('%s then %s, prior %s: %s' % (a, b, 'live' if prior else 'none', br))
    need(not breaks, 'no property breaks in %d runs (%d found)' % (runs, len(breaks)), breaks[:8])


@S.case('rules: a coined name beside a listed one teaches the listed story nothing', 'code H2b, RootShell')
def _():
    k = rules_keys()
    late = item('New Linux flaw Pipe2Shell (CVE-2026-55555) disclosed weeks after Fragnesia', source='SecurityWeek',
                link='https://sw.test/pipe2shell', published=N.at(10))
    for extra in ([], [item('Pipe2Shell PoC released', source='Outlet P', published=N.at(11))]):
        (stories, _, _), _ = N.link([late] + extra, k, N.LIVE_PRIOR)
        kernel = N.story_with(stories, N.KERNEL_CVE) or {'keys': [], 'title': None}
        need(not {'Pipe2Shell', 'CVE-2026-55555'} & set(kernel['keys']),
             'the Fragnesia story learns neither Pipe2Shell nor CVE-2026-55555 (%d more items)' % len(extra),
             kernel['keys'])
    root = item('Fragnesia, also tracked as RootShell, hits more servers', source='Outlet R', published=N.at(10))
    (stories, _, _), _ = N.link([root], k, N.LIVE_PRIOR)
    need('RootShell' not in (N.story_with(stories, N.KERNEL_CVE) or {'keys': []})['keys'],
         'a name join teaches no coined name')


@S.case('rules: an item opening a story never puts a listed id beside another CVE', 'security G, H')
def _():
    k = rules_keys()
    for head in ('GateBleed: CVE-2023-4966 and CVE-2026-7777 exploited',
                 'Citrix Bleed CVE-2023-4966 and CVE-2026-7777 exploited'):
        (stories, _, _), _ = N.link([item(head, source='Outlet G', published=N.at(8)),
                                     item('Acme CVE-2026-7777 flaw exploited', source='Outlet A',
                                          published=N.at(9))], k, {})
        cb = N.story_with(stories, N.CITRIX_BLEED_CVE) or {'keys': []}
        need('CVE-2026-7777' not in cb['keys'] and 'Citrix Bleed' in cb['keys'],
             '%r: Citrix Bleed\'s story holds its id and the name, never CVE-2026-7777' % head, cb['keys'])


@S.case('rules: a listed name with several ids, seen beside one of them, stays one story', 'code R1')
def _():
    k = rules_keys()
    for name, ids in (('Dirty Frag', DIRTY_IDS), ('Plex2Shell', PLEX_IDS)):
        its = [item('%s Linux flaw %s exploited' % (name, ids[0]), source='Outlet A', published=N.at(8)),
               item('%s: %s and %s analysis' % (name, ids[0], ids[1]), source='Rapid7', published=N.at(9)),
               item('%s attacks spread' % name, source='Outlet C', published=N.at(10))]
        (stories, _, _), _ = N.link(its, k, {})
        homes_ = {s['id'] for s in stories if name in s['keys'] or set(ids[:2]) & set(s['keys'])}
        need(len(homes_) == 1, '%s and its ids sit in one story' % name, [s['keys'] for s in stories])


@S.case('rules: a name-only headline read first no longer keeps the name from the CVE\'s story', 'rules page')
def _():
    k = rules_keys()
    its = [item('Dirty Frag attacks spread', source='Outlet C', published=N.at(8)),
           item('Linux CVE-2026-43284 exploited in attacks', source='Outlet A', published=N.at(9))]
    (stories, _, _), _ = N.link(its, k, {})
    s = N.story_with(stories, 'CVE-2026-43284') or {'keys': []}
    need('Dirty Frag' in s['keys'], 'the CVE-2026-43284 story holds Dirty Frag', [x['keys'] for x in stories])
    squat = item('Citrix Bleed returns: CVE-2026-7777 exploited', source='Outlet S', published=N.at(8))
    (stories, _, _), _ = N.link([squat], k, {})
    need(not any('Citrix Bleed' in x['keys'] for x in stories),
         'a listed name printed only beside a foreign CVE opens no name-only story', [x['keys'] for x in stories])


@S.case('rules: a social post never matches a name the list has moved off a quiet story', 'code M1b')
def _():
    k = rules_keys()
    (s1, _, _), _ = N.link([item('Linux Kernel CVE-2026-46300 exploited to root servers', published=N.at(9))], k, {})
    saved = d.story_state(s1, {}, N.at(12), k)
    moved = names_keys(drop=('Fragnesia',), extra=[DIRTY, PLEX, dict(N.FRAGNESIA, ids=['CVE-2026-77777'])])
    day2 = N.at(12) + timedelta(days=1)
    (s2, _, _), _ = N.link([item('Linux CVE-2026-77777 exploited in attacks', published=N.at(9) + timedelta(days=1))],
                           moved, saved, now=day2)
    post = dict(item('#Fragnesia is everywhere today', source='Someone, Bluesky', published=day2, kind='social'))
    matched, _, _ = d.link_social([post], s2, saved, moved, day2)
    on = [sid for _, hits in matched for sid, _, _ in hits]
    need('cve-2026-46300' not in on, 'the post does not match the quiet CVE-2026-46300 story', on)


# The third review round (2026-11-25): routes the grid could not produce until it gained
# the product, kev and live axes above. The analyst chose: split KEV groups by listed
# name, and an item a named story may not learn from opens its own story.

@S.case('rules: a coined name taught to a named story never carries a foreign CVE there', 'security M1')
def _():
    k = names_keys()
    for prior in (N.LIVE_PRIOR, {}):
        its = [item('Linux CVE-2026-46300 exploited to root servers', source='Outlet L', published=N.at(7))] if not prior \
            else []
        its += [item('RootShell flaw CVE-2026-46300 exploited in attacks', source='Outlet A', published=N.at(8)),
                item('RootShell flaw CVE-2026-77701 exploited in attacks', source='Outlet B', published=N.at(9))]
        (stories, _, _), _ = N.link(its, k, prior)
        s = N.story_with(stories, N.KERNEL_CVE) or {'keys': []}
        need('CVE-2026-77701' not in s['keys'] and N.story_with(stories, 'CVE-2026-77701'),
             'CVE-2026-77701 has its own story, not the Fragnesia one (prior %s)' % ('live' if prior else 'none'),
             [x['keys'] for x in stories])
    # a headline naming Fragnesia beside the coined name still sits on the Fragnesia story
    # (spec S4.6), whichever of its names the story was joined by first
    its = [item('RootShell flaw CVE-2026-46300 exploited in attacks', source='Outlet A', published=N.at(8)),
           item('RootShell flaw CVE-2026-77702 exploited, weeks after Fragnesia', source='Outlet B', published=N.at(9))]
    (stories, _, _), _ = N.link(its, k, N.LIVE_PRIOR)
    s = N.story_with(stories, N.KERNEL_CVE) or {'keys': [], 'id': None}
    need('CVE-2026-77702' not in s['keys'] and s['id'] in N.homes(stories, its[1]['link'])
         and N.story_with(stories, 'CVE-2026-77702'),
         'it sits on the Fragnesia story, teaches it nothing, and CVE-2026-77702 has its own story',
         [(x['id'], x['keys']) for x in stories])


@S.case('rules: a product headline with a new CVE opens its own story beside a named one', 'security M2')
def _():
    k = names_keys()
    its = [item('Linux Kernel CVE-2026-55555 exploited in attacks', source='Outlet P', published=N.at(8)),
           item('CVE-2026-55555 PoC released', source='Outlet Q', published=N.at(9))]
    (stories, _, _), _ = N.link(its, k, N.LIVE_PRIOR)
    kernel = N.story_with(stories, N.KERNEL_CVE) or {'keys': [], 'id': None}
    new = N.story_with(stories, 'CVE-2026-55555') or {'id': None}
    need('CVE-2026-55555' not in kernel['keys'] and new['id'] and new['id'] != kernel['id'],
         'CVE-2026-55555 opens its own story; the Fragnesia story does not learn it', [x['keys'] for x in stories])
    need(not N.homes(stories, its[0]['link']) or kernel['id'] not in N.homes(stories, its[0]['link']),
         'and the headline does not sit on the Fragnesia story', N.homes(stories, its[0]['link']))


@S.case('rules: a CISA KEV day never puts a listed CVE and an unlisted one in one story', 'code N1')
def _():
    k = names_keys(extra=[N.entry('LegacyHive', 'flaw', ['CVE-2026-62832'],
                                  vendor_product='Microsoft Windows User Profile Service')])
    kernel = (N.kev_item(N.KERNEL_CVE, 'Linux', 'Kernel', '2026-11-18') +
              N.kev_item('CVE-2026-99001', 'Linux', 'Kernel', '2026-11-18') +
              [item('Linux kernel CVE-2026-99001 use-after-free exploited', source='Outlet K', published=N.at(9))])
    windows = [it for c in ('CVE-2026-62832', 'CVE-2026-62901', 'CVE-2026-62902')
               for it in N.kev_item(c, 'Microsoft', 'Windows', '2026-11-18')]
    for name, its, listed, other in (('Fragnesia', kernel, N.KERNEL_CVE, 'CVE-2026-99001'),
                                     ('LegacyHive', windows, 'CVE-2026-62832', 'CVE-2026-62901')):
        for prior in ({}, N.LIVE_PRIOR):
            (stories, _, _), _ = N.link(its, k, prior)
            named = [s for s in stories if name in s['keys']]
            need(len(named) == 1 and listed in named[0]['keys'] and other not in named[0]['keys'],
                 '%s holds its CVE and not %s (prior %s)' % (name, other, 'live' if prior else 'none'),
                 [(s['title'], s['keys']) for s in stories])
            need(N.story_with(stories, other) and N.story_with(stories, other)['title'] != name,
                 'and %s\'s own story is not titled %s' % (other, name))
    # a saved named story holding an unlisted CVE too: CISA lists that CVE beside another
    # kernel one, and the other stays apart (the saved story comes back without its bound
    # name, and the grouping runs before the bind)
    pr = copy.deepcopy(N.LIVE_PRIOR)
    pr['cve-2026-46300']['keys'].append('CVE-2026-61111')
    (stories, _, _), _ = N.link(N.kev_item('CVE-2026-61111', 'Linux', 'Kernel', '2026-11-18') +
                                N.kev_item('CVE-2026-61112', 'Linux', 'Kernel', '2026-11-18'), k, pr)
    held = N.story_with(stories, 'CVE-2026-61111') or {'keys': []}
    need('Fragnesia' in held['keys'] and 'CVE-2026-61112' not in held['keys'],
         'CVE-2026-61112 stays out of the saved Fragnesia story', [s['keys'] for s in stories])
    php = [it for c in N.PHP_IDS for it in N.kev_item(c, 'PHP Group', 'PHP', '2026-11-18')]
    (stories, _, _), _ = N.link(php, k, {})
    need(len([s for s in stories if set(N.PHP_IDS) <= set(s['keys'])]) == 1,
         'PHP2Shell\'s two CVEs, both listed under it, still group', [s['keys'] for s in stories])


@S.case('rules: a saved story keyed by a variant takes the name only under the listed-name rule', 'code N2')
def _():
    k = names_keys(extra=[dict(DIRTY, variants=['Copy Fail 2']), PLEX,
                          N.entry('Gremlin Net', 'attack', ['CVE-2026-88001'], variants=['GremlinNet'])])

    def saved(title, ks):
        return {'title': title, 'keys': ks, 'terms': [], 'kev': [], 'first_seen': '2026-11-10T12:00:00+00:00',
                'last_seen': '2026-11-17T14:00:00+00:00', 'seen': {}, 'learned': []}
    # saved before P2, when the names were plain keys
    prior = {'copy-fail-2': saved('Copy Fail 2', ['Copy Fail 2']),
             'gremlinnet': saved('GremlinNet', ['GremlinNet', 'CVE-2026-88001'])}
    its = [item('Copy Fail 2 exploit published', source='Outlet C', published=N.at(8)),
           item('CVE-2026-88001 exploited again', source='Outlet G', published=N.at(9))]
    (stories, _, _), _ = N.link(its, k, prior)
    by = {s['id']: s['keys'] for s in stories}
    need(N.homes(stories, its[0]['link']) == ['copy-fail-2'] and 'Dirty Frag' in by.get('copy-fail-2', []),
         'a variant-only saved story still takes its name when no story holds the ids', by)
    need('Gremlin Net' not in by.get('gremlinnet', []), 'an attack variant never brings the attack name to a story '
         'holding a CVE (P1)', by)


# The fourth review round (2026-11-25). The analyst chose: clean up saved stories on load,
# and a product join teaches a named story no made-up name.

def live_shape_prior():
    """LIVE_PRIOR with the foreign CVEs the live state/stories.json holds on Nov 25: the
    PHP2Shell story learned Check Point CVE-2026-123039 through the name and
    CVE-2026-126714 through the product; the Linux Kernel story learned the KVM
    CVE-2026-99312 and the honest pair CVE-2026-98432 (printed beside its own CVE)."""
    pr = copy.deepcopy(N.LIVE_PRIOR)
    php, kern = pr['cve-2026-109618'], pr['cve-2026-46300']
    php['keys'] += ['CVE-2026-123039', 'CVE-2026-126714']
    php['learned'] += [
        {'key': 'CVE-2026-123039', 'source': 'SecurityWeek', 'date': '2026-11-13', 'via': 'key', 'match': 'PHP2Shell',
         'title': 'PHP2Shell Exploited in Destructive Check Point Gateway Attacks'},
        {'key': 'CVE-2026-126714', 'source': 'The Hacker News', 'date': '2026-11-20', 'via': 'product', 'match': 'PHP',
         'title': 'phpAfterShell Explained'}]
    kern['keys'] += ['CVE-2026-99312', 'CVE-2026-98432', 'KernBleed']
    kern['learned'] = [
        {'key': 'CVE-2026-99312', 'source': 'The Hacker News', 'date': '2026-11-20', 'via': 'product',
         'match': 'Linux Kernel', 'title': 'Linux KVM Flaw CVE-2026-99312'},
        {'key': 'CVE-2026-98432', 'source': 'Outlet H', 'date': '2026-11-10', 'via': 'key', 'match': N.KERNEL_CVE,
         'title': 'CVE-2026-46300 and CVE-2026-98432 chained'},
        {'key': 'KernBleed', 'source': 'Outlet K', 'date': '2026-11-12', 'via': 'product', 'match': 'Linux Kernel',
         'title': 'Linux Kernel bug dubbed KernBleed lets attackers root servers'}]
    return pr


@S.case('rules: saved CVEs a named story learned by a forbidden route leave it on load', 'code M-A')
def _():
    k = names_keys()
    pr = live_shape_prior()
    its = [item('Check Point gateways still hit via CVE-2026-123039', source='Outlet C', published=N.at(8)),
           item('Linux KVM flaw CVE-2026-99312 exploit released', source='Outlet V', published=N.at(9)),
           item('PHP CVE-2026-115560 patch bypassed', source='Outlet P', published=N.at(10)),
           item('KernBleed exploit kit sold on forums', source='Outlet B', published=N.at(11)),
           item('CVE-2026-98432 actively exploited', source='Outlet D', published=N.at(12))]
    (stories, _, _), _ = N.link(its, k, pr)
    php = N.story_with(stories, 'CVE-2026-109618') or {'id': None, 'keys': []}
    kern = N.story_with(stories, N.KERNEL_CVE) or {'id': None, 'keys': []}
    for it, cve in zip(its[:3], ('CVE-2026-123039', 'CVE-2026-99312', 'CVE-2026-115560')):
        own = N.story_with(stories, cve) or {'id': None}
        need(own['id'] and own['id'] not in (php['id'], kern['id']) and N.homes(stories, it['link']) == [own['id']],
             '%r sits on its own story, under no Known as line' % it['title'], [(s['id'], s['keys']) for s in stories])
    need('KernBleed' not in kern['keys'], 'a made-up name learned by product leaves the named story', kern['keys'])
    hon = N.story_with(stories, 'CVE-2026-98432') or {'id': None}
    need(hon['id'] == kern['id'], 'a CVE learned beside the story\'s own CVE stays (P3 allows it)',
         [(s['id'], s['keys']) for s in stories])


@S.case('rules: a product headline teaches a named story no made-up name', 'code L-A, security Low 1')
def _():
    k = names_keys()
    its = [item('Linux Kernel CVE-2026-46300 exploited', source='Outlet A', published=N.at(8)),
           item('Linux Kernel bug dubbed KernBleed lets attackers root servers', source='Outlet B', published=N.at(9)),
           item('Linux Kernel RootShell exploit released', source='Outlet C', published=N.at(10))]
    (stories, _, _), _ = N.link(its, k, N.LIVE_PRIOR)
    kern = N.story_with(stories, N.KERNEL_CVE) or {'keys': [], 'title': None}
    need(not {'KernBleed', 'RootShell'} & set(kern['keys']), 'the Fragnesia story learns neither name', kern['keys'])
    need(kern['title'] in ('Fragnesia', 'Linux Kernel'), 'and keeps its title', kern['title'])


# The fifth review round: the clean-up on load, completed (no new rule; the analyst's
# choice of the fourth round carried through).

@S.case('rules: a dropped CVE\'s KEV listing follows it, and the terms it gave leave', 'code M1, security LOW 1')
def _():
    k = names_keys()
    pr = live_shape_prior()
    php = pr['cve-2026-109618']
    php['kev'].append(N.kev_rec('CVE-2026-123039', 'Check Point', 'Multiple Products', '2026-11-13',
                                'Check Point Multiple Products Incorrect Permission Assignment Vulnerability'))
    php['terms'].append('Multiple Products')
    its = [item('Check Point gateways still hit via CVE-2026-123039', source='Outlet C', published=N.at(8)),
           item('Attackers exploit flaw in Check Point Multiple Products gateways', source='Outlet M',
                published=N.at(9)),
           item('PHP2Shell attacks continue', source='Outlet P', published=N.at(10))]
    (stories, _, _), _ = N.link(its, k, pr)
    cp = N.story_with(stories, 'CVE-2026-123039') or {'kev': [], 'terms': [], 'id': None}
    ph = N.story_with(stories, 'CVE-2026-109618') or {'kev': [], 'terms': [], 'id': None}
    need([x['cve'] for x in cp['kev']] == ['CVE-2026-123039'] and 'Multiple Products' in cp['terms'],
         'the Check Point story holds the KEV listing and its term', cp)
    need('CVE-2026-123039' not in [x['cve'] for x in ph['kev']] and 'Multiple Products' not in ph['terms'],
         'and the PHP2Shell story holds neither', (ph['kev'], ph['terms']))
    need(ph['id'] not in N.homes(stories, its[1]['link']), 'so the id-less Check Point headline no longer joins '
         'PHP2Shell by product', N.homes(stories, its[1]['link']))
    # no item carries the CVE: the listing stays on the story it was on, so it is saved;
    # since the first-run follow-up (code review M1) it waits in kev_parked, not kev
    (stories, _, _), _ = N.link(its[2:], k, pr)
    ph = N.story_with(stories, 'CVE-2026-109618') or {'kev': [], 'learned_before': []}
    need('CVE-2026-123039' in [x['cve'] for x in ph.get('kev_parked', [])]
         and 'CVE-2026-123039' not in [x['cve'] for x in ph['kev']]
         and any(l['key'] == 'CVE-2026-123039' for l in ph['learned_before']),
         'with no story for the CVE today, its listing (parked) and record stay to be saved',
         (ph['kev'], ph.get('kev_parked')))
    saved1 = d.story_state(stories, pr, N.at(12), k)
    need(any(x['cve'] == 'CVE-2026-123039' for x in saved1['cve-2026-109618']['kev']),
         'and the saved story holds the parked listing', [x['cve'] for x in saved1['cve-2026-109618']['kev']])
    # a quiet saved story already holds the CVE: it is not saved today, so the listing
    # stays on the PHP2Shell story, which is
    pr2 = copy.deepcopy(pr)
    pr2['cve-2026-123039'] = {'title': 'Check Point', 'keys': ['CVE-2026-123039'], 'terms': [], 'kev': [],
                              'learned': [], 'seen': {}, 'first_seen': '2026-11-14T12:00:00+00:00',
                              'last_seen': '2026-11-17T14:00:00+00:00'}
    (stories, _, _), _ = N.link(its[2:], k, pr2)
    ph = N.story_with(stories, 'CVE-2026-109618') or {'kev': []}
    saved = d.story_state(stories, pr2, N.at(12), k)
    need(any(x['cve'] == 'CVE-2026-123039' for r in saved.values() for x in r.get('kev', [])),
         'a quiet story holding the CVE does not lose the listing from the saved state',
         {sid: [x['cve'] for x in r.get('kev', [])] for sid, r in saved.items()})


@S.case('rules: the clean-up on load catches every stray learned key', 'security LOW 2 to 4, code L1')
def _():
    pr = copy.deepcopy(N.LIVE_PRIOR)
    kern, php = pr['cve-2026-46300'], pr['cve-2026-109618']
    # a listed id of another name, learned by product; a listed name with none of its ids
    kern['keys'] += ['CVE-2026-43284', 'Plex2Shell']
    kern['learned'] = [
        {'key': 'CVE-2026-43284', 'source': 'O', 'date': '2026-11-10', 'via': 'product', 'match': 'Linux Kernel',
         'title': 'Linux Kernel CVE-2026-43284'},
        {'key': 'Plex2Shell', 'source': 'O', 'date': '2026-11-11', 'via': 'product', 'match': 'Linux Kernel',
         'title': 'Linux Kernel Plex2Shell'}]
    # a child learned through a stray id
    php['keys'] += ['CVE-2026-123039', 'CVE-2026-130000']
    php['learned'] += [
        {'key': 'CVE-2026-123039', 'source': 'O', 'date': '2026-11-13', 'via': 'key', 'match': 'PHP2Shell',
         'title': 'PHP2Shell hits Check Point'},
        {'key': 'CVE-2026-130000', 'source': 'O', 'date': '2026-11-14', 'via': 'key', 'match': 'CVE-2026-123039',
         'title': 'CVE-2026-123039 and CVE-2026-130000'}]
    its = [item('Linux CVE-2026-46300 exploited again', source='Outlet A', published=N.at(8)),
           item('PHP CVE-2026-109618 exploited again', source='Outlet B', published=N.at(9))]
    k2 = names_keys(extra=[DIRTY, PLEX])
    (stories, _, _), _ = N.link(its, k2, pr)
    kern_s = N.story_with(stories, N.KERNEL_CVE) or {'keys': []}
    php_s = N.story_with(stories, 'CVE-2026-109618') or {'keys': []}
    need(not {'CVE-2026-43284', 'Dirty Frag', 'Plex2Shell'} & set(kern_s['keys']),
         'the Fragnesia story keeps neither Dirty Frag\'s id nor a listed name without its ids', kern_s['keys'])
    need(not {'CVE-2026-123039', 'CVE-2026-130000'} & set(php_s['keys']),
         'and the PHP2Shell story drops the stray id and the id learned through it', php_s['keys'])


@S.case('rules: a product headline with a listed name\'s other id joins that name\'s story', 'code L2')
def _():
    k = rules_keys()

    def saved(ks, terms):
        return {'title': 'Linux Kernel', 'keys': ks, 'terms': terms, 'kev': [], 'learned': [], 'seen': {},
                'first_seen': '2026-11-10T12:00:00+00:00', 'last_seen': '2026-11-17T14:00:00+00:00'}
    pr = {'cve-2026-43284': saved(['CVE-2026-43284'], ['Linux Kernel'])}
    (stories, _, _), _ = N.link([item('Linux Kernel CVE-2026-43500 exploited in attacks', source='Outlet A',
                                      published=N.at(8))], k, pr)
    s = N.story_with(stories, 'CVE-2026-43284') or {'keys': []}
    need({'CVE-2026-43500', 'Dirty Frag'} <= set(s['keys']), 'Dirty Frag\'s story learns its other id',
         [x['keys'] for x in stories])


if __name__ == '__main__':
    sys.exit(S.run(sys.argv[1] if len(sys.argv) > 1 else None))
