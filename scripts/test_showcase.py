# -*- coding: utf-8 -*-
"""Offline checks for showcase.py, the filter the public showcase build must pass every
file through so no feed marked "showcase": false reaches it.

The fixtures copy the shapes the real saved data had on 2026-11-17, when MSNightmare2000
read through Nitter left a trace in eleven places of that day's issue, in stories.json
and in seen.json. The last checks run over the saved issues themselves when a state
folder is there (BUGATU_STATE, else ../state). No feed is private since 2026-11-30, when
the X feeds were marked showcase: true, so one check asserts the filter returns every
saved issue unchanged; the rest run on a copy of feeds.json with the X feeds marked
private again: each issue is filtered, rendered as its page, its Left out page and its
week's page, and the HTML is searched for those feeds. The checks for the X feeds deleted
from feeds.json without being recorded build their own filter and search for that copy's
names, handles and hosts. CI has no state folder and says it skipped them.

    python test_showcase.py
"""
import copy, io, json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import showcase  # noqa: E402

failures = []


def check(name, ok, detail=''):
    print('%s  %s' % ('ok  ' if ok else 'FAIL', name))
    if not ok:
        failures.append(name)
        if detail != '':
            print('      %s' % (detail,))


def raises(fn, exc=showcase.ShowcaseLeak):
    try:
        fn()
    except exc as err:
        return err
    return None


MSN = {'id': 'x_msnightmare2000', 'name': 'MSNightmare2000, X', 'kind': 'social', 'platform': 'X',
       'handle': 'MSNightmare2000', 'researcher': True, 'left_out': 'count', 'showcase': False}
SHA = {'id': 'x_0xsha', 'name': '0xsha, X', 'kind': 'social', 'platform': 'X', 'handle': '0xsha',
       'showcase': False}
DWI = {'id': 'dwi_mastodon', 'name': 'Dark Web Informer, Mastodon', 'kind': 'social', 'platform': 'Mastodon',
       'url': 'https://infosec.exchange/@DarkWebInformer.rss', 'relay': True, 'left_out': 'count'}
BLEEP = {'id': 'bleepingcomputer', 'name': 'BleepingComputer', 'kind': 'news',
         'url': 'https://www.bleepingcomputer.com/feed/'}
HOSTS = ['nitter.netbub.com', 'nitter.kareem.one', 'nitter.jaydenha.uk']
JONAS = {'id': 'x_jonaslyk', 'name': 'jonasLyk, X', 'kind': 'social', 'platform': 'X', 'handle': 'jonasLyk',
         'showcase': False}
CIMP = {'id': 'bsky_cimpanu', 'name': 'Catalin Cimpanu, Bluesky', 'kind': 'social'}
REG = {'id': 'theregister', 'name': 'The Register', 'kind': 'news'}
SHOWN = [BLEEP, DWI, CIMP, REG]
FEEDS = {'_comment': 'feeds', '_nitter_instances_comment': 'probed 2026-11-12', 'nitter_instances': list(HOSTS),
         'feeds': SHOWN + [MSN, SHA, JONAS]}

MSN_POST = {'source': 'MSNightmare2000, X', 'date': 'Nov 17', 'text': 'SignDrop part two',
            'link': 'https://x.com/MSNightmare2000/status/2122664471764083186', 'on': [], 'notes': [],
            'mirror': True, 'agreed': True, 'published': '2026-11-17T10:00:00+00:00'}
DWI_POST = {'source': 'Dark Web Informer, Mastodon', 'date': 'Nov 17', 'text': 'A breach claim',
            'link': 'https://infosec.exchange/@DarkWebInformer/1', 'on': [], 'notes': [],
            'published': '2026-11-17T09:00:00+00:00'}
CIMPANU = {'source': 'Catalin Cimpanu, Bluesky', 'date': 'Nov 17', 'text': 'Anthropic and disclosure',
           'link': 'https://bsky.app/profile/campuscodi.risky.biz/post/3n2ixjblgos2o', 'on': [], 'notes': [],
           'published': '2026-11-17T11:41:00+00:00'}
FIRST = {'source': 'MSNightmare2000, X', 'link': 'https://x.com/MSNightmare2000/status/2120395194545864828',
         'text': 'SignDrop', 'date': '2026-11-11'}
MSN_ITEM = {'source': 'MSNightmare2000, X', 'source_id': 'x_msnightmare2000', 'author': 'MSNightmare2000',
            'key': 'https://x.com/msnightmare2000/status/2122664471764083186',
            'link': 'https://x.com/MSNightmare2000/status/2122664471764083186', 'via': 'nitter.netbub.com',
            'mirror': True, 'agreed': True, 'title': 'SignDrop part two'}
NEWS_ITEM = {'source': 'BleepingComputer', 'source_id': 'bleepingcomputer', 'title': 'Check Point flaw exploited',
             'link': 'https://www.bleepingcomputer.com/news/security/check-point/'}


def issue_fixture():
    return {
        'date': '2026-11-17',
        'lanes': [
            {'key': 'exploited', 'name': 'Reported exploitation',
             'cards': [{'id': 'signdrop', 'title': 'SignDrop', 'first_post': dict(FIRST),
                        'counts': '3 items · 2 sources · Nov 12 to 13 · 2 social posts',
                        'social': [dict(MSN_POST), dict(CIMPANU)], 'items': [dict(NEWS_ITEM)]},
                       {'id': 'checkpoint', 'title': 'Check Point', 'social': [dict(MSN_POST)],
                        'counts': '1 items · 1 source · Nov 13 · 1 social post',
                        'items': [dict(NEWS_ITEM)],
                        # a card's first-post line as the run writes it: no source, the link says whose
                        'first_post': {'text': 'First posted on X by MSNightmare2000, Nov 11', 'link': FIRST['link']},
                        }],
             # a compact row's notes carry the first-post line as text (digest.py, the row's reason)
             'compact': [{'source': 'BleepingComputer', 'title': 'Acme patched', 'story': 'acme',
                          'notes': ['Reported exploited by BleepingComputer',
                                    'First posted on X by MSNightmare2000, Nov 11']},
                         # a story whose title ends like a feed name is still a story
                         {'source': 'The Register', 'title': 'Grok on X leaks', 'story': 'grok', 'name': 'Grok, X',
                          'notes': ['First posted on Mastodon by itm4n, Nov 10']}],
             'rollups': []},
            {'key': 'research', 'name': 'Research', 'cards': [], 'compact': [], 'rollups': []}],
        'sources': [
            {'kind': 'News', 'feeds': [{'name': 'BleepingComputer', 'state': '4 new', 'error': ''}]},
            {'kind': 'Social', 'feeds': [
                {'name': 'Dark Web Informer, Mastodon', 'state': '17 new', 'error': ''},
                {'name': 'MSNightmare2000, X', 'state': '1 new, via nitter.netbub.com, checked against '
                                                        'nitter.kareem.one', 'error': ''},
                {'name': '0xsha, X', 'state': 'failed', 'error': 'no Nitter instance answered'}]},
            {'kind': 'Other', 'feeds': [{'name': 'jonasLyk, X', 'state': 'none new', 'error': ''}]}],
        'failed': [{'name': '0xsha, X', 'error': 'no Nitter instance answered (tried nitter.netbub.com)'}],
        'kev': [{'date': 'Nov 13', 'added': '2026-11-13', 'cve': 'CVE-2026-2', 'product': 'Acme',
                 'name': 'Acme Widget, X', 'covered': True, 'via': 'story', 'story': 'cve-2026-2'}],
        'ai_groups': {'offered': [['MSNightmare2000, X', 'https://x.com/MSNightmare2000/status/5'],
                                  ['Catalin Cimpanu, Bluesky', 'https://bsky.app/x/3']]},
        'counts': {'feeds': 5, 'loaded': 4, 'items': 62,
                   'social': {'posts': 24, 'on_cards': 2, 'panel': 3, 'left_out': 19}},
        'social': [dict(CIMPANU), dict(MSN_POST, link='https://x.com/MSNightmare2000/status/3'), dict(DWI_POST)],
        'social_left_out': [dict(CIMPANU, link='https://bsky.app/x/2'),
                            dict(MSN_POST, link='https://x.com/MSNightmare2000/status/4')],
        'social_left_out_counts': [{'source': 'Dark Web Informer, Mastodon', 'count': 16},
                                   {'source': 'MSNightmare2000, X', 'count': 1}],
        'priority': {'items': [{'source': 'MSNightmare2000, X', 'link': MSN_POST['link'], 'rating': 'Watch'},
                               {'source': 'BleepingComputer', 'link': NEWS_ITEM['link'], 'rating': 'Investigate'}]},
        'inputs': {
            'nfeeds': 2,
            'health': [{'id': 'bleepingcomputer', 'name': 'BleepingComputer', 'kind': 'news', 'error': None},
                       {'id': 'x_msnightmare2000', 'name': 'MSNightmare2000, X', 'kind': 'social',
                        'via': 'nitter.netbub.com, checked against nitter.kareem.one', 'error': None}],
            'items': [dict(NEWS_ITEM), dict(MSN_ITEM)],
            'researcher_posts': [dict(MSN_ITEM)],
            'prior': {'signdrop': {'title': 'SignDrop', 'first_seen': '2026-11-11', 'first_post': dict(FIRST),
                                   'keys': ['name:signdrop']}}},
    }


def trace_free(obj):
    """The private feeds' names, ids, handle links and Nitter hosts found in obj's JSON text."""
    text = json.dumps(obj, ensure_ascii=False).lower()
    found = [m for m in ['msnightmare2000', 'x_0xsha', '0xsha, x', 'jonaslyk', 'x.com/0xsha/', 'nitter',
                         'first posted on x'] if m in text]
    return found


# ---------------------------------------------------------------- the feed list

f = showcase.Filter(FEEDS)
before = copy.deepcopy(FEEDS)
out = f.feeds()
check('feeds: every showcase: false feed is left out and the rest keep their order',
      [x['id'] for x in out['feeds']] == ['bleepingcomputer', 'dwi_mastodon', 'bsky_cimpanu', 'theregister'],
      out['feeds'])
check('feeds: the Nitter instance list is dropped when no showcase feed reads through Nitter',
      'nitter_instances' not in out and '_comment' in out, sorted(out))
check('feeds: the input is not changed', FEEDS == before)

PUBLIC_X = {'id': 'x_public', 'name': 'Public, X', 'kind': 'social', 'platform': 'X', 'handle': 'Public'}
keep = showcase.Filter(dict(FEEDS, feeds=FEEDS['feeds'] + [PUBLIC_X])).feeds()
check('feeds: the Nitter instance list stays while a showcase feed still reads through Nitter',
      keep.get('nitter_instances') == HOSTS and [x['id'] for x in keep['feeds']][-1] == 'x_public', keep)

odd = showcase.Filter({'feeds': [dict(MSN, id='quoted', name='Quoted, X', handle='quoted', showcase='false'),
                                 dict(MSN, id='zero', name='Zero, X', handle='zero', showcase=0),
                                 dict(BLEEP, id='shown', name='Shown Feed', showcase=True),
                                 dict(MSN, id='null', name='Null, X', handle='null', showcase=None)]}).feeds()
check('feeds: a showcase value other than true or absent counts as private (a "false" string, 0, null)',
      [x['id'] for x in odd['feeds']] == ['shown'], odd['feeds'])

real_path = os.path.join(HERE, 'feeds.json')
with io.open(real_path, encoding='utf-8') as fh:
    real_feeds = json.load(fh)
real_out = showcase.Filter(real_feeds).feeds()
real_x = [x for x in real_feeds['feeds'] if x.get('platform') == 'X']
# since 2026-11-30 the X posts ship (the showcase spec's D3 and L4): every X feed is marked
# showcase: true, and the filter returns feeds.json as it is, so the public render goes on
check('feeds.json: every X feed is marked showcase: true, and the showcase copy keeps them',
      real_x and all(x.get('showcase') is True for x in real_x)
      and [x['id'] for x in real_out['feeds'] if x.get('platform') == 'X'] == [x['id'] for x in real_x],
      [x['id'] for x in real_x])
check('feeds.json: the showcase copy is feeds.json unchanged, the Nitter instance list included',
      real_out == {k: v for k, v in real_feeds.items() if 'retired_feeds' not in k}
      and real_out.get('nitter_instances') == real_feeds['nitter_instances'], sorted(real_out))
check('feeds: the instance comment goes with the instance list', '_nitter_instances_comment' not in out)
check('feeds.json: load_feeds reads the real file by default', showcase.load_feeds() == real_feeds)
check('feeds.json: the retired private list is there for the filter and left out of the showcase copy',
      isinstance(real_feeds.get('retired_feeds'), list)
      and not any('retired_feeds' in k for k in real_out), sorted(real_out))

# ---------------------------------------------------------------- a saved issue

data = issue_fixture()
pristine = copy.deepcopy(data)
clean = f.issue(data)
check('issue: the input is not changed', data == pristine)
check('issue: no private feed name, id, X post link or Nitter host is left anywhere', not trace_free(clean),
      trace_free(clean))
cards = clean['lanes'][0]['cards']
check('issue: a card loses the private post and its first-post line but keeps its other posts and items',
      [p['source'] for p in cards[0]['social']] == ['Catalin Cimpanu, Bluesky'] and 'first_post' not in cards[0]
      and cards[0]['items'] == [NEWS_ITEM], cards[0])
check('issue: a card whose only post was private keeps an empty post list, not a missing one',
      cards[1]['social'] == [] and cards[1]['items'] == [NEWS_ITEM], cards[1])
check("issue: a card's first-post line with no source goes on its X link",
      'first_post' not in cards[1], cards[1])
check("issue: a compact row keeps its other notes and loses the first-post line",
      clean['lanes'][0]['compact'][0]['notes'] == ['Reported exploited by BleepingComputer']
      and clean['lanes'][0]['compact'][0]['title'] == 'Acme patched', clean['lanes'][0]['compact'])
check("issue: a story row named like 'Grok, X' and a showcase feed's first-post line stay",
      clean['lanes'][0]['compact'][1] == pristine['lanes'][0]['compact'][1], clean['lanes'][0]['compact'])
check("issue: a KEV row whose flaw name ends ', X' stays", clean['kev'] == pristine['kev'], clean['kev'])
check('issue: a [source, link] pair from a private feed goes whole, the showcase pair stays',
      clean['ai_groups']['offered'] == [['Catalin Cimpanu, Bluesky', 'https://bsky.app/x/3']], clean['ai_groups'])
check("issue: each card's 'N social posts' comes down by its removed posts, and goes at none",
      cards[0]['counts'] == '3 items · 2 sources · Nov 12 to 13 · 1 social post'
      and cards[1]['counts'] == '1 items · 1 source · Nov 13', [c['counts'] for c in cards])
check('issue: the inputs feed count comes down with the health rows', clean['inputs']['nfeeds'] == 1,
      clean['inputs'].get('nfeeds'))
check('issue: the panel and the Left out list keep the other posts in order',
      [p['source'] for p in clean['social']] == ['Catalin Cimpanu, Bluesky', 'Dark Web Informer, Mastodon']
      and [p['link'] for p in clean['social_left_out']] == ['https://bsky.app/x/2'],
      (clean['social'], clean['social_left_out']))
check('issue: the left-out tally keeps only the other count-only feeds',
      clean['social_left_out_counts'] == [{'source': 'Dark Web Informer, Mastodon', 'count': 16}])
check('issue: the Sources panel keeps the other feeds and drops a group left with none',
      [(s['kind'], [x['name'] for x in s['feeds']]) for s in clean['sources']]
      == [('News', ['BleepingComputer']), ('Social', ['Dark Web Informer, Mastodon'])], clean['sources'])
check('issue: a private feed that failed leaves the failed list', clean['failed'] == [], clean['failed'])
check('issue: the feed counts come down by the private feeds, and loaded by the ones that answered',
      clean['counts']['feeds'] == 2 and clean['counts']['loaded'] == 2, clean['counts'])
check('issue: the post counts come down by the removed posts, a post on two cards counted once',
      clean['counts']['social'] == {'posts': 20, 'on_cards': 1, 'panel': 2, 'left_out': 17}
      and clean['counts']['items'] == 62, clean['counts'])
check('issue: the run inputs lose the private health row, items and researcher posts',
      [h['id'] for h in clean['inputs']['health']] == ['bleepingcomputer']
      and clean['inputs']['items'] == [NEWS_ITEM] and clean['inputs']['researcher_posts'] == [],
      clean['inputs'])
check("issue: a prior story keeps everything but its first-post line",
      clean['inputs']['prior']['signdrop'] == {'title': 'SignDrop', 'first_seen': '2026-11-11', 'keys': ['name:signdrop']},
      clean['inputs']['prior'])
check('issue: the priority list keeps the news item', clean['priority']['items'] == [pristine['priority']['items'][1]])

old = {'date': '2026-10-31', 'lanes': [],
       'sources': [{'kind': 'News', 'feeds': [{'name': 'BleepingComputer', 'state': '4 new', 'error': ''}]}],
       'failed': [], 'counts': {'feeds': 1, 'loaded': 1, 'social': {'posts': 1, 'on_cards': 0, 'panel': 1, 'left_out': 0}},
       'social': [dict(CIMPANU)], 'social_left_out': []}
check('issue: an issue from before the private feeds comes back unchanged', f.issue(old) == old)

check('issue: an issue with no counts or sources still filters',
      f.issue({'date': '2026-11-17', 'social': [dict(MSN_POST), dict(CIMPANU)]}) == {'date': '2026-11-17',
                                                                                     'social': [CIMPANU]})

shout = f.issue({'social': [dict(MSN_POST, source='MSNIGHTMARE2000, x')]})
check('issue: a source spelled in another case is still the private feed', shout == {'social': []}, shout)

retired = f.issue({'sources': [{'kind': 'Social', 'feeds': [
    {'name': 'vxunderground, X', 'state': 'none new', 'error': ''},
    {'name': 'Dark Web Informer, Mastodon', 'state': '', 'error': ''}]}]})
check('issue: an X feed that has left feeds.json is still private while only private feeds use X',
      retired == {'sources': [{'kind': 'Social', 'feeds': [{'name': 'Dark Web Informer, Mastodon', 'state': '',
                                                            'error': ''}]}]},
      retired)
with_x = showcase.Filter(dict(FEEDS, feeds=FEEDS['feeds'] + [PUBLIC_X]))
kept_x = with_x.issue({'social': [dict(CIMPANU, source='Public, X'), dict(CIMPANU, source='0xsha, X')]})
check('issue: once a showcase feed reads X, the showcase X feed stays and the named private one goes',
      [p['source'] for p in kept_x['social']] == ['Public, X'], kept_x)
err = raises(lambda: with_x.issue({'social': [dict(CIMPANU, source='vxunderground, X')]}))
check('issue: once a showcase feed reads X, an unrecorded X feed is not guessed either way: it stops the build',
      err is not None and err.leaks == [('$.social[0]', 'unrecorded feed vxunderground, X')], err and err.leaks)

# a feed taken out of the run: recorded in retired_feeds, or not recorded at all
no_msn = [x for x in FEEDS['feeds'] if x['id'] != 'x_msnightmare2000']
recorded = showcase.Filter(dict(FEEDS, feeds=no_msn, retired_feeds=[
    {'id': MSN['id'], 'name': MSN['name'], 'handle': MSN['handle'], 'platform': 'X', 'showcase': False}]))
rec_clean = recorded.issue(issue_fixture())
check('retired: a private feed moved to retired_feeds is still filtered everywhere',
      not trace_free(rec_clean) and rec_clean == clean, trace_free(rec_clean))
check('retired: the retired list stays out of the showcase feeds.json',
      'retired_feeds' not in recorded.feeds() and 'x_msnightmare2000' not in json.dumps(recorded.feeds()))
# a showcase feed taken out of the run (Dark Web Informer retired): its old posts and rows stay as they were
no_dwi = showcase.Filter(dict(FEEDS, feeds=[x for x in FEEDS['feeds'] if x['id'] != 'dwi_mastodon'],
                              retired_feeds=[{'id': DWI['id'], 'name': DWI['name']}]))
check('retired: a retired showcase feed keeps its old posts, rows and counts untouched',
      no_dwi.issue(issue_fixture()) == clean, no_dwi.issue(issue_fixture()))
err = raises(lambda: showcase.Filter(dict(FEEDS, feeds=[x for x in FEEDS['feeds'] if x['id'] != 'dwi_mastodon']))
             .issue(issue_fixture()))
check("retired: a showcase feed deleted instead of retired stops the build, and the error says it is unknown",
      err is not None and 'does not know' in str(err) and 'marked showcase: false' not in str(err)
      and all(m.startswith('unrecorded feed ') for _, m in err.leaks), str(err))
public_only = showcase.Filter({'feeds': SHOWN, 'nitter_instances': []})
bare = public_only.issue(issue_fixture())
check('retired: with every X feed gone and none recorded, the X posts, rows, first-post lines and hosts still go',
      not trace_free(bare), trace_free(bare))
bare_seen = public_only.seen({'seen_urls': ['https://x.com/0xsha/status/21201', 'https://bsky.app/x/1'],
                              'runs': [{'x_feeds': {'0xsha, X': 'nitter.kareem.one'}, 'feeds': 31}]})
check('retired: seen.json loses X post links and X run-log entries no feed names any more',
      bare_seen == {'seen_urls': ['https://bsky.app/x/1'], 'runs': [{'feeds': 31}]}, bare_seen)

odd_vals = f.issue({'social': [dict(CIMPANU, source=['a', 'list']), dict(CIMPANU, source=None, id={'x': 1})]})
check('issue: a source, id or name that is not a string is kept, not a crash', len(odd_vals['social']) == 2)

# ---------------------------------------------------------------- what the filter cannot place: fail closed

err = raises(lambda: f.issue({'social': [dict(CIMPANU, text='Read via nitter.netbub.com today')]}))
check('leak: a showcase post whose text names a Nitter instance stops the build', err is not None)
check('leak: the error names where the trace is', err is not None and '$.social[0].text' in str(err)
      and err.leaks and err.leaks[0][0] == '$.social[0].text', str(err))
err = raises(lambda: f.stories({'acme': {'title': 'Seen first on MSNightmare2000, X', 'keys': []}}))
check('leak: a story title naming a private feed stops the build', err is not None)
err = raises(lambda: f.issue({'lanes': [{'cards': [{'links': ['https://x.com/0xsha/status/1']}]}],
                              'note': 'see https://X.com/0xsha/status/9'}))
check("leak: a private account's X post link left in free text stops the build", err is not None
      and any(p == '$.note' for p, _ in err.leaks), err and err.leaks)
check('leak: a list entry that is a private X post link is removed, not reported',
      err is not None and not any(p.startswith('$.lanes') for p, _ in err.leaks), err and err.leaks)
err = raises(lambda: f.issue({'lanes': [{'cards': [{'summary': 'Proof of concept from @jonasLyk on Tuesday'}]}]}))
check("leak: a private account's handle alone in free text stops the build", err is not None
      and err.leaks == [('$.lanes[0].cards[0].summary', 'jonasLyk')], err and err.leaks)
check('leak: a handle inside a longer word is not a trace',
      f.leaks({'t': 'see 0xsha256 and MSNightmare20001'}) == [], f.leaks({'t': 'see 0xsha256 and MSNightmare20001'}))
check('leak: leaks() on clean output finds nothing', f.leaks(clean) == [])
check('markers: names, ids, handles and hosts, all lowercase',
      {'msnightmare2000, x', 'x_msnightmare2000', 'msnightmare2000', 'nitter.netbub.com'} <= set(f.markers())
      and all(m == m.lower() for m in f.markers()), f.markers())
check("leak: a key naming a private feed is found by leaks(), at the key's own path",
      f.leaks({'x': {'0xsha, X': 1}}) == [('$.x.0xsha, X', '0xsha, X')], f.leaks({'x': {'0xsha, X': 1}}))
err = raises(lambda: f.issue({'ai_groups': {'groups': [{'items': ['Proof of concept by jonasLyk']}]}}))
check('leak: a showcase list entry that mentions a handle stops the build instead of vanishing', err is not None
      and err.leaks == [('$.ai_groups.groups[0].items[0]', 'jonasLyk')], err and err.leaks)
check('leak: an unrecorded Nitter host is a trace while no showcase feed reads X',
      public_only.leaks({'t': 'read via nitter.example.net'}) == [('$.t', 'nitter.example.net')]
      and public_only.leaks({'t': "'nitter_instances', read through Nitter instances. Nitter."}) == [],
      public_only.leaks({'t': 'nitter_instances, Nitter instances'}))
check('scan_text: finds every private name, handle and host in a file as whole words',
      f.scan_text('see MSNightmare2000 and 0xsha256 via nitter.netbub.com; jonasLyk, X')
      == ['MSNightmare2000', 'nitter.netbub.com', 'jonasLyk, X'], f.scan_text('see MSNightmare2000 and 0xsha256 via '
                                                                              'nitter.netbub.com; jonasLyk, X'))

none = showcase.Filter({'feeds': SHOWN + [PUBLIC_X]})
check('no private feeds and X read in the showcase: nothing is a trace and everything comes back as it was',
      none.leaks(pristine) == [] and none.issue(old) == old and none.feeds() == {'feeds': SHOWN + [PUBLIC_X]})

# a feed the data names that feeds.json does not know, live or retired: stop, never guess
err = raises(lambda: f.issue({'sources': [{'kind': 'News', 'feeds': [{'name': 'Mystery Feed', 'state': '', 'error': ''}]}]}))
check('unrecorded: a Sources row for a feed feeds.json does not know stops the build', err is not None
      and err.leaks == [('$.sources[0].feeds[0]', 'unrecorded feed Mystery Feed')], err and err.leaks)
err = raises(lambda: public_only.seen({'feeds': {'x_0xsha': {}}, 'runs': [{'gaps': ['0xsha, X']}]}))
check('unrecorded: a deleted private feed left in seen.json feeds or a run gap stops the build', err is not None
      and sorted(p for p, _ in err.leaks) == ['$.feeds.x_0xsha', '$.runs[0].gaps'], err and err.leaks)
err = raises(lambda: f.seen({'runs': [{'gaps': ['Old Feed'], 'errors': {'Gone Feed': 'HTTP 404'}}]}))
check('unrecorded: a run log naming an unknown feed in gaps or errors stops the build', err is not None
      and len(err.leaks) == 2, err and err.leaks)
check('unrecorded: a gap on a private feed is removed, on a showcase feed kept',
      f.seen({'runs': [{'gaps': ['0xsha, X', 'Dark Web Informer, Mastodon']}]})
      == {'runs': [{'gaps': ['Dark Web Informer, Mastodon']}]})
check('seen: a gaps list the filter empties goes, as the run log writes none then',
      f.seen({'runs': [{'at': 1, 'gaps': ['0xsha, X']}, {'at': 2, 'gaps': []}]})
      == {'runs': [{'at': 1}, {'at': 2, 'gaps': []}]})
seen_in = {'feeds': {'x_0xsha': {}, 'bleepingcomputer': {}}, 'seen_urls': ['https://x.com/0xsha/status/1']}
stories_in = {'s': {'title': 'T', 'first_post': dict(FIRST)}}
seen_copy, stories_copy = copy.deepcopy(seen_in), copy.deepcopy(stories_in)
f.seen(seen_in), f.stories(stories_in)
check('seen() and stories() do not change their input', seen_in == seen_copy and stories_in == stories_copy)
plain_line = {'text': 'Seen first on X, Nov 9', 'link': FIRST['link']}
only_link = f.issue({'lanes': [{'cards': [{'id': 'c', 'first_post': plain_line}]}]})
check("a card's first-post line goes on its private X link alone, whatever its text",
      only_link == {'lanes': [{'cards': [{'id': 'c'}]}]}, only_link)
# a showcase X account retired from the run keeps its old posts, rows and seen links
ret_x = showcase.Filter(dict(FEEDS, retired_feeds=[{'id': 'x_public', 'name': 'Public, X', 'platform': 'X',
                                                    'handle': 'Public'}]))
public_data = {'social': [dict(CIMPANU, source='Public, X', link='https://x.com/Public/status/1')],
               'sources': [{'kind': 'Social', 'feeds': [{'name': 'Public, X', 'state': 'none new', 'error': ''}]}]}
check('retired: a retired showcase X feed keeps its posts and Sources row',
      ret_x.issue(public_data) == public_data, ret_x.issue(public_data))
check('retired: a retired showcase X feed keeps its seen links, and the private ones still go',
      ret_x.seen({'seen_urls': ['https://x.com/Public/status/1', 'https://x.com/0xsha/status/2']})
      == {'seen_urls': ['https://x.com/Public/status/1']})

# what must stay
on_post = f.issue({'social': [dict(CIMPANU, on=[['Grok, X', 'grok'], ['Acme', '']])]})
check("keep: a showcase post's link to a story titled 'Grok, X' stays", on_post['social'][0]['on']
      == [['Grok, X', 'grok'], ['Acme', '']], on_post)
QUIET = dict(DWI, id='quiet', name='Quiet Account, Bluesky', platform='Bluesky', showcase=False)
for kind, feed in (('Bluesky account', QUIET),
                   ('news feed', dict(BLEEP, id='pn_feed', name='Private News', showcase=False))):
    err = raises(lambda: showcase.Filter({'feeds': [BLEEP, feed]}), showcase.ShowcaseConfigError)
    check('config: a private %s is refused: the filter knows only X accounts well enough to remove them' % kind,
          err is not None, err)
err = raises(lambda: f.issue({'queue': [dict(NEWS_ITEM, link='https://www.netflix.com/0xsha/status/1')]}))
check("keep: an item on a host that merely ends in 'x.com' is not removed as an X post (its handle stops the build)",
      err is not None and [p for p, _ in err.leaks] == ['$.queue[0].link'], err and err.leaks)
check('keep: a mobile.x.com post link of a private account still goes',
      f.issue({'q': [{'link': 'https://mobile.x.com/0xsha/status/7', 'title': 't'}]}) == {'q': []})
err = raises(lambda: showcase.Filter({'feeds': [], 'retired_feeds': [{'id': 'x_0xsha', 'name': '0xsha, X',
                                                                      'platform': 'X', 'showcase': False}]}), ValueError)
check('retired: a private X feed without its handle is refused', err is not None, err)
err = raises(lambda: showcase.Filter({'feeds': [], 'retired_feeds': [{'id': 'x_0xsha', 'name': '0xsha, X',
                                                                      'showcase': False}]}), ValueError)
check("retired: a private feed named 'Author, X' without platform or handle is refused too", err is not None, err)
dormann = {'source': 'Dark Web Informer, Mastodon', 'date': 'Nov 17', 'link': 'https://infosec.exchange/@x/2',
           'text': 'First posted on X by the vendor, then deleted', 'on': [], 'notes': []}
err = raises(lambda: f.issue({'social': [dict(dormann)]}))
check("keep: a showcase post whose text opens 'First posted on X by' is not removed: it stops the build for a look",
      err is not None and err.leaks == [('$.social[0].text', 'First posted on X by')], err and err.leaks)
errs = f.seen({'runs': [{'at': 1, 'errors': {'0xsha, X': 'e', 'BleepingComputer': 'f'}},
                        {'at': 2, 'errors': {'0xsha, X': 'e'}}]})
check("keep: a run's errors map keeps the showcase feed's error, and stays as {} when only a private feed failed",
      errs == {'runs': [{'at': 1, 'errors': {'BleepingComputer': 'f'}}, {'at': 2, 'errors': {}}]}, errs)
err = raises(lambda: showcase.Filter({'feeds': [BLEEP, DWI]}).stories(
    {'s': {'title': 'T', 'first_post': {'source': 'Quiet Account, Bluesky', 'link': 'https://bsky.app/q/1'}}}))
check('unrecorded: stories.json naming a deleted feed in a first-post line stops the build', err is not None
      and err.leaks == [('$.s.first_post', 'unrecorded feed Quiet Account, Bluesky')], err and err.leaks)
err = raises(lambda: f.issue({'social': [dict(CIMPANU, source='Quiet Account, Bluesky')]}))
check('unrecorded: a post from a feed feeds.json does not know stops the build', err is not None, err)
check('leak: a Nitter host under another subdomain is a trace',
      f.scan_text('rss.nitter.example.net') == ['nitter.example.net'], f.scan_text('rss.nitter.example.net'))
up = f.issue({'sources': [{'kind': 'News', 'feeds': [{'name': 'BleepingComputer', 'state': '', 'error': 'x'}]}],
              'failed': [{'name': 'BleepingComputer', 'error': 'x'}, {'name': '0xsha, X', 'error': 'y'}],
              'counts': {'feeds': 1, 'loaded': 0}})
check('counts: a private failure with no Sources row never raises loaded', up['counts'] == {'feeds': 1, 'loaded': 0},
      up['counts'])
empty = showcase.Filter({})
check('an empty feeds.json filters nothing', empty.feeds() == {} and empty.issue({'a': ['b']}) == {'a': ['b']})

# ---------------------------------------------------------------- stories.json and seen.json

stories = {'signdrop': {'title': 'SignDrop', 'first_post': dict(FIRST), 'keys': ['name:signdrop'],
                        'first_seen': '2026-11-11'},
           'cve-2026-1': {'title': 'Acme', 'keys': ['cve:CVE-2026-1']}}
st = f.stories(stories)
check('stories: a story loses its first-post line and keeps the rest',
      st == {'signdrop': {'title': 'SignDrop', 'keys': ['name:signdrop'], 'first_seen': '2026-11-11'},
             'cve-2026-1': stories['cve-2026-1']}, st)

# names.json (the names build, P3): entries are keyed by name and carry 'kind', so the
# filter must never read one as a feed row; posts never teach names
names_reg = {'version': 1, 'sightings': {}, 'learned': {
    'SignDrop': {'kind': 'attack', 'ids': [], 'story': 'signdrop', 'caught': 'quoted', 'kev': {},
                 'first_seen': '2026-11-11', 'first_seen_at': None, 'last_seen': '2026-11-12',
                 'taught_by': {'source': 'BleepingComputer', 'date': '2026-11-11', 'title': 'SignDrop',
                               'link': 'https://www.bleepingcomputer.com/news/security/signdrop/',
                               'how': 'opened the story'}}}}
names_copy = copy.deepcopy(names_reg)
check('names: a register taught by outlets passes unchanged, and the input is not changed',
      f.names_register(names_reg) == names_reg and names_reg == names_copy)
leaky = copy.deepcopy(names_reg)
leaky['sightings']['PolyShell'] = [{'source': 'MSNightmare2000, X', 'date': '2026-11-17', 'title': 'PolyShell',
                                    'link': 'https://x.com/MSNightmare2000/status/1', 'stories': []}]
leaky['learned']['SignDrop']['taught_by'] = dict(FIRST, how='opened the story', title='SignDrop')
nr = f.names_register(leaky)
check('names: a sighting or teacher from a private feed is stripped, the entry and the name stay',
      nr['sightings'] == {'PolyShell': []} and 'taught_by' not in nr['learned']['SignDrop']
      and nr['learned']['SignDrop']['ids'] == [], nr)
check('names: a private handle left in a name stops the build',
      raises(lambda: f.names_register({'version': 1, 'sightings': {}, 'learned': {
          'MSNightmare2000 Bug': {'kind': 'flaw', 'ids': []}}})) is not None)

seen = {'feeds': {'bleepingcomputer': {'last_ok': '2026-11-17'}, 'x_msnightmare2000': {'last_ok': '2026-11-17'},
                  'x_0xsha': {'last_ok': '2026-11-16'}},
        'seen_urls': ['https://www.bleepingcomputer.com/a', 'https://x.com/0xsha/status/2120169573773365410',
                      'https://X.com/MSNightmare2000/status/1'],
        'runs': [{'date': '2026-11-17', 'x_feeds': {'MSNightmare2000, X': 'nitter.netbub.com, checked against '
                                                                          'nitter.kareem.one',
                                                    '0xsha, X': 'nitter.kareem.one'}, 'feeds': 31},
                 {'date': '2026-11-10', 'feeds': 25},
                 {'date': '2026-11-18', 'x_feeds': {'Public, X': 'nitter.netbub.com', '0xsha, X': 'x'}}]}
sn = showcase.Filter(dict(FEEDS, feeds=FEEDS['feeds'] + [PUBLIC_X])).seen(seen)
check('seen: the per-feed state and the seen links lose the private feeds',
      sorted(sn['feeds']) == ['bleepingcomputer'] and sn['seen_urls'] == ['https://www.bleepingcomputer.com/a'], sn)
check('seen: a run log map left empty by the filter is dropped, one with a showcase feed stays',
      sn['runs'][0] == {'date': '2026-11-17', 'feeds': 31} and sn['runs'][1] == seen['runs'][1]
      and sn['runs'][2] == {'date': '2026-11-18', 'x_feeds': {'Public, X': 'nitter.netbub.com'}}, sn['runs'])
check('seen: a map that was already empty stays', f.seen({'runs': [{'x_feeds': {}}]}) == {'runs': [{'x_feeds': {}}]})

# ---------------------------------------------------------------- the real saved issues, when there are any

state = os.environ.get('BUGATU_STATE') or os.path.join(os.path.dirname(HERE), 'state')
issues_dir = os.path.join(state, 'issues')
days = sorted(n for n in os.listdir(issues_dir) if re.fullmatch(r'\d{4}-\d{2}-\d{2}\.json', n)) \
    if os.path.isdir(issues_dir) else []
if not days:
    print('skip  the real saved issues: no state folder at %s (set BUGATU_STATE to run them)' % state)
else:
    import issue  # noqa: E402
    # since 2026-11-30 no feed is private: the filter hands every saved issue back as it was,
    # the same test public_render.py makes before it renders, so a failure here means the
    # public render would refuse
    shown, changed = showcase.Filter(real_feeds), []
    for name in days:
        with io.open(os.path.join(issues_dir, name), encoding='utf-8') as fh:
            raw = json.load(fh)
        try:
            if shown.issue(raw) != raw:
                changed.append(name)
        except (showcase.ShowcaseLeak, showcase.ShowcaseConfigError) as err:
            changed.append('%s raised: %s' % (name, err))
    check('real issues: with feeds.json as it is, the filter returns every saved issue unchanged (%d issues)'
          % len(days), not changed, changed[:3])
    # the checks below run the guard as if the X feeds were still private (showcase: false),
    # a what-if on a copy of feeds.json: the X days are the only real data that can show the
    # guard still removes a private feed everywhere and keeps the counts true
    # the X feeds may sit in 'feeds' or, once retired, in 'retired_feeds'
    live_feeds = copy.deepcopy(real_feeds)
    for x in live_feeds['feeds'] + (live_feeds.get('retired_feeds') or []):
        if x.get('platform') == 'X':
            x['showcase'] = False
    saved, problems, rendered, removed = {}, [], 0, []
    real = showcase.Filter(live_feeds)
    # with nothing private in the copy, or nothing of it in the saved issues, every trace
    # search below would pass without looking
    check('real issues: the what-if copy has X feeds to hide, so the trace checks search for something',
          bool(real.markers()), real.markers())
    for name in days:
        with io.open(os.path.join(issues_dir, name), encoding='utf-8') as fh:
            raw = json.load(fh)
        try:
            saved[raw['date']] = real.issue(raw)
        except showcase.ShowcaseLeak as leak:
            problems.append('%s: %s' % (name, leak))
            continue
        if saved[raw['date']] != raw:
            removed.append(name)
    check('real issues: every saved issue filters with no trace left (%d issues)' % len(days), not problems,
          problems[:3])
    check('real issues: the what-if removes the X feeds from at least one saved issue (%d did)' % len(removed),
          removed)

    def adds_up(x):
        c, s = x.get('counts') or {}, (x.get('counts') or {}).get('social') or {}
        rows = sum(len(g.get('feeds') or []) for g in x.get('sources') or [])
        inp = x.get('inputs') or {}
        cards_ok = all(int(m.group(1)) == len(cd.get('social') or []) if m else not cd.get('social')
                       for ln in x.get('lanes') or [] for cd in ln.get('cards') or []
                       for m in [showcase.SOCIAL_SUFFIX.search(cd.get('counts') or '')])
        return (c.get('feeds') == rows and c.get('loaded') == rows - len(x.get('failed') or [])
                and (not s or s['posts'] == s['on_cards'] + s['panel'] + s['left_out'])
                and ('nfeeds' not in inp or inp['nfeeds'] == len(inp.get('health') or []))
                and cards_ok)
    off = []
    for name in days:
        with io.open(os.path.join(issues_dir, name), encoding='utf-8') as fh:
            raw = json.load(fh)
        if adds_up(raw) and raw['date'] in saved and not adds_up(saved[raw['date']]):
            off.append(name)
    check('real issues: counts that added up before the filter still add up after it', not off, off)
    if '2026-11-13' in saved:
        # the first day of the X feeds, counted by hand from the raw issue (31 sources, 68 social
        # posts: 6 on cards, 11 in the panel, 51 left out): 3 X feeds, 7 X posts (1 on a card,
        # 6 left out), the SignDrop card's 3 posts down to 2
        foot = issue.footer(saved['2026-11-13'])
        sd = [c for ln in saved['2026-11-13']['lanes'] for c in ln['cards'] if c.get('id') == 'signdrop']
        check('real 2026-11-13: the footer and the SignDrop card show the hand-counted numbers',
              '28 sources, 28 loaded' in foot and '61 social posts: 5 on cards, 11 in the social panel, 45 left out' in foot
              and sd and sd[0]['counts'].endswith(' · 2 social posts'), (foot[:400], sd and sd[0]['counts']))
    else:
        print('skip  real 2026-11-13: that issue is not in %s, so its hand count did not run' % issues_dir)
    hits = []
    for day, data in sorted(saved.items()):
        pages = [issue.render_daily(data), issue.render_left_out(data),
                 issue.render_weekly(issue.build_weekly(saved, day))]
        rendered += len(pages)
        for page in pages:
            found = [m for m in real.markers() + ['nitter.', 'first posted on x'] if m in page.lower()]
            if found:
                hits.append((day, found))
    check('real issues: no rendered page, Left out page or week page names a private feed (%d pages)' % rendered,
          not hits, hits[:3])
    # the X trial over and the X feeds deleted from feeds.json without moving to the retired list;
    # every other retired feed stays recorded (Dark Web Informer's Mastodon account since 2026-12-02)
    forgot = showcase.Filter(dict(real_feeds, feeds=[x for x in real_feeds['feeds'] if x.get('platform') != 'X'],
                                  nitter_instances=[],
                                  retired_feeds=[x for x in real_feeds.get('retired_feeds') or []
                                                 if x.get('platform') != 'X']))
    gaps = []
    for name in days:
        with io.open(os.path.join(issues_dir, name), encoding='utf-8') as fh:
            raw = json.load(fh)
        try:
            out = forgot.issue(raw)
        except showcase.ShowcaseLeak as leak:
            gaps.append('%s raised: %s' % (name, leak))
            continue
        page = (issue.render_daily(out) + issue.render_left_out(out) + json.dumps(out, ensure_ascii=False)).lower()
        found = [m for m in real.markers() if m in page]
        if found:
            gaps.append('%s rendered %s' % (name, found))
    check('real issues: with the X feeds deleted and not recorded, no page or filtered JSON names them or a host',
          not gaps, gaps[:3])
    for fname, fn, closed in (('stories.json', forgot.stories, False), ('seen.json', forgot.seen, True)):
        path = os.path.join(state, fname)
        if os.path.isfile(path):
            with io.open(path, encoding='utf-8') as fh:
                obj = json.load(fh)
            try:
                text = json.dumps(fn(obj), ensure_ascii=False).lower()
                ok = not closed and not [m for m in real.markers() if m in text]
            except showcase.ShowcaseLeak as leak:
                # stopped for the right reason: the X feeds' entries feeds.json no longer knows
                ok = closed and all(m.startswith('unrecorded feed x_') for _, m in leak.leaks)
            check('real %s with the X feeds deleted and not recorded: %s' % (
                fname, 'stops the build' if closed else 'filters clean'), ok)
    for fname, fn in (('stories.json', real.stories), ('seen.json', real.seen)):
        path = os.path.join(state, fname)
        if os.path.isfile(path):
            with io.open(path, encoding='utf-8') as fh:
                obj = json.load(fh)
            err = raises(lambda: fn(obj))
            check('real %s: filters with no trace left' % fname, err is None, err)

print()
print('%d failed' % len(failures) if failures else 'all checks passed')
sys.exit(1 if failures else 0)
