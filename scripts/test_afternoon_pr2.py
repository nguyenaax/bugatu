#!/usr/bin/env python3
"""Checks for the afternoon update, PR 2: the update as data, its backups and replay
(the afternoon update's plan, section 10). These call digest.run_update
and the replay directly, as the plan says; PR 3 wires main() to them.

Written before the code as afternoon_pr2_checks.py, failing until PR 2 landed; PR 2
renamed it test_afternoon_pr2.py, so .github/run_tests.py runs it with the other suites.
Run it by hand from this folder:

    python test_afternoon_pr2.py              # every check
    python test_afternoon_pr2.py "safety:"    # the checks whose name holds the text

The day: the day before's run at 9:00 AM ET on Nov 17, the first edition at 9:00 AM ET on
Nov 18 and the update at 5:02 PM ET, each from fixture feeds (afternoon_harness.py), with
a stand-in model. The first two runs are today's code; each check's arrange half runs
them, and a failure there prints SETUP ERROR instead of blaming the update. Every check
runs on its own temp state/ and digests/; nothing touches the live state, the pages,
DIGEST_BACKUP_DIR, Gemini, Nitter or the network.

The checks named 'review:' came from the code review of PR 2's first commit
(2026-11-18), one or more per finding, F1 to F6, and its notes; each failed on that
commit's code.
"""
import copy, io, json, os, shutil, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import afternoon_harness as H  # noqa: E402
from afternoon_harness import (d, issue, priority, summary, need, pre, arrange, Sandbox, Suite, at,  # noqa: E402
                               same_time, text_of, DAY, DAY_BEFORE, T_FIRST, T_UPDATE, T_UPDATE2, T_NEXT)
from datetime import timedelta  # noqa: E402

S = Suite('Afternoon update, PR 2 (the update as data, its backups and replay)')

# the stories, by id
SONICOS, EXCHANGE, FORTIWEB, VCENTER = 'cve-2026-7003', 'cve-2026-7011', 'cve-2026-7001', 'cve-2026-7012'
NETSCALER, GRAFANA, IVANTI, ISE = 'cve-2026-7006', 'cve-2026-7008', 'cve-2026-7002', 'cve-2026-7005'
SMA, ZYXEL, LANGFLOW, OPENFIRE = 'cve-2026-7004', 'cve-2026-7017', 'cve-2026-7014', 'cve-2026-7015'
# headlines the checks follow
MFA = 'https://bc.test/sonicwall-mfa'                 # joined SonicOS by vendor at 9 AM; SMA undoes it at 5 PM
GAMMA_ROW, GAMMA_NEW = 'https://rec.test/gamma-breach', 'https://dr.test/gamma-intrusion'
WIDGET_MORE, WIDGET_STORE = 'https://sw.test/widget-more', 'https://rec.test/widget-store'
DELTA_ZYXEL, DELTA_ROUTERS = 'https://csd.test/delta-zyxel', 'https://reg.test/delta-routers'
BACKUP = 'update-2026-11-18-220200'
BACKUP2 = 'update-2026-11-18-231000'

PHISH_ONLY = H.MORNING.plus(rows={'The Record': [r for r in H.AFTERNOON_ROWS['The Record'] if 'payroll' in r[1]]})
LATER = H.AFTERNOON.plus(rows={'BleepingComputer': [
    ('Jenkins CVE-2026-7020 flaw disclosed', 'https://bc.test/jenkins', 'Jenkins disclosed a flaw.', at(22, 50))]})
NEXT_MORNING = H.AFTERNOON.plus(rows={'BleepingComputer': [
    ('Jenkins CVE-2026-7030 flaw disclosed', 'https://bc.test/jenkins-next', 'Jenkins disclosed a flaw.', at(13, 0, 19))]})


def n(link):
    return d.normalize_url(link)


def day(sb, model=None, feeds=H.MORNING):
    """The arrange half: the day before and the first edition, with today's code."""
    with arrange():
        return H.morning(sb, model=model if model is not None else H.Model(), feeds=feeds)


def links_of_data(data):
    return {n(k[1]) for k in H.places(data)}


def every_row(data):
    """Every headline, row, post and Left out row in an issue."""
    out = []
    for ln in data['lanes']:
        for c in ln['cards']:
            out += c['items'] + list(c.get('social') or [])
        out += ln['compact'] + ln.get('rollups', [])
    out += list(data.get('social', [])) + list(data.get('social_left_out', []))
    for g in data.get('left_out', []):
        out += g['items']
    return out


def summary_calls(model, text):
    return [p for p in model.of('summary') if text in p]


def stamped(r):
    return 'added_at' in r


# ------------------------------------------------------------------- the build

@S.case("update: one build from the morning's items plus the new", 'A1, G1, B1')
def _():
    with Sandbox() as sb:
        m = day(sb)
        real, calls = d.build_issue, []

        def spy(*a, **k):
            calls.append((a, k))
            return real(*a, **k)
        sb.patch(d, 'build_issue', spy)
        H.update(sb, model=H.Model())
        need(len(calls) == 1, 'the update builds the day once', len(calls))
        inp = calls[0][0][0]
        need(inp['prior'] == m['inputs']['prior'], "from the story state the day began with (inputs.prior)")
        need(inp['now'] == m['inputs']['now'], "with the rules' clock at the first edition's time (inputs.now)")
        offered = {n(i['link']) for i in inp['items']}
        need(H.MORNING_LINKS <= offered and (H.AFTERNOON.links() - H.MORNING.links()) <= offered,
             "from the morning's items plus the new ones")
        need(sorted(os.listdir(os.path.dirname(sb.issue_path()))) == ['%s.json' % DAY_BEFORE, '%s.json' % DAY],
             'into the one saved record for the day', os.listdir(os.path.dirname(sb.issue_path())))
        u = sb.issue()
        need([e.get('kind') for e in u.get('editions') or []] == ['first', 'update'], 'whose editions list both runs',
             u.get('editions'))
        st = sb.stories()
        seen = (st.get(FORTIWEB) or {}).get('seen') or {}
        need(n('https://bc.test/fortiweb-patch') in seen and n('https://reg.test/fortiweb-admins') in seen,
             "stories.json holds both runs' links, as one run over the whole day would", sorted(seen))
        need(ISE in st and SMA in st, 'and the stories the update opened', sorted(st)[:20])


@S.case('update: morning New story tags', 'B1')
def _():
    with Sandbox() as sb:
        m = day(sb)
        H.update(sb, model=H.Model())
        u = sb.issue()
        was = {c['id']: c['status'] for _, c in H.all_cards(m)}
        now = {c['id']: c['status'] for _, c in H.all_cards(u)}
        pre(was.get(SONICOS) == 'new' and was.get(FORTIWEB) == 'new', 'the morning shows New story cards', was)
        for sid, status in was.items():
            if status == 'new' and sid in now:
                need(now[sid] == 'new', 'a morning New story stays New story: %s' % sid, now[sid])
        need((u.get('priority') or {}).get('last_issue') == DAY_BEFORE,
             "the marker still compares with yesterday's issue", (u.get('priority') or {}).get('last_issue'))


@S.case('update: no morning item lost or doubled', 'B2')
def _():
    with Sandbox() as sb:
        m = day(sb)
        H.update(sb, model=H.Model())
        u = sb.issue()
        before, after = H.places(m), H.places(u)
        lost = [k for k in before if k not in after]
        need(not lost, "every morning headline, row and post is still on the issue or its Left out page", lost)
        doubled = {k: v for k, v in after.items() if len(v) != len(set(v))}
        need(not doubled, 'and none appears twice in one place', doubled)


@S.case('update: the time stamps', 'G1')
def _():
    with Sandbox() as sb:
        m = day(sb)
        H.update(sb, model=H.Model())
        u = sb.issue()
        new = H.AFTERNOON.links() - H.MORNING.links()
        rows = [r for r in every_row(u) if r.get('link')]
        late = [r for r in rows if n(r['link']) in new]
        need(late and all(same_time(r.get('added_at'), T_UPDATE) for r in late),
             "every item the update fetched carries the update's time",
             [(r.get('title') or r.get('text', ''))[:40] for r in late if not same_time(r.get('added_at'), T_UPDATE)][:5])
        early = [r for r in rows if n(r['link']) in H.MORNING_LINKS and stamped(r)]
        need(not early, 'morning items carry none', [r.get('title') for r in early][:5])
        kev = {r['cve']: r for r in u['kev']}
        need(same_time(kev.get('CVE-2026-7001', {}).get('added_at'), T_UPDATE)
             and not stamped(kev.get('CVE-2026-109618', {})), "KEV rows too: the 3 PM listing stamped, the morning's not")
        items = u['inputs']['items']
        need(all(same_time(i.get('added_at'), T_UPDATE) for i in items if n(i['link']) in new)
             and not any(stamped(i) for i in items if n(i['link']) in H.MORNING_LINKS),
             "and so are the saved inputs: new items stamped, the morning's not")


@S.case("update: the day's facts", 'G2')
def _():
    with Sandbox() as sb:
        m = day(sb)
        H.update(sb, model=H.Model())
        u = sb.issue()
        inp = u['inputs']
        need(any((i.get('kev') or {}).get('cve') == 'CVE-2026-7001' for i in inp['kev_items']),
             "the KEV list is the update's", [(i.get('kev') or {}).get('cve') for i in inp['kev_items']])
        need('CVE-2026-7001' in inp['catalog'] and inp['catalog'].get('CVE-2026-109618') !=
             m['inputs']['catalog'].get('CVE-2026-109618'), "the KEV records are the update's, laid over the morning's")
        need('CVE-2026-7005' in text_of(inp.get('lookups')), "the lookups cover the update's CVEs")
        xs = [h for h in inp['health'] if ', X' in h.get('name', '')]
        need(xs and all(h.get('via') == 'nitter.five.test, checked against nitter.six.test' for h in xs),
             "feed health is the update's", [h.get('via') for h in xs])
        need(inp.get('health_first') == m['inputs']['health'], "and the morning's feed health is kept beside it")
        runs = inp.get('runs') or []
        need(len(runs) == 2 and runs[0].get('kind') == 'first' and same_time(runs[0].get('at'), T_FIRST)
             and runs[1].get('kind') == 'update' and same_time(runs[1].get('at'), T_UPDATE)
             and runs[1].get('kev_release') == H.KEV_RELEASE_AFTERNOON, 'inputs.runs records both runs', runs)


@S.case('update: KEV feed down at 5 PM', 'I5, G2')
def _():
    with Sandbox() as sb:
        m = day(sb)
        H.update(sb, model=H.Model(), feeds=H.AFTERNOON.plus(fail=['CISA KEV']))
        u = sb.issue()
        need(u.get('editions') and len(u['editions']) == 2, 'the update still runs', u.get('editions'))
        need([r['cve'] for r in u['kev']] == [r['cve'] for r in m['kev']], "the morning's KEV panel stays",
             [r['cve'] for r in u['kev']])
        need(u['inputs']['kev_items'] == m['inputs']['kev_items'] and
             u['inputs']['catalog'].get('CVE-2026-109618') == m['inputs']['catalog'].get('CVE-2026-109618'),
             "and so do the morning's KEV records")


@S.case('update: a feed down at 5 PM', 'I5')
def _():
    with Sandbox() as sb:
        m = day(sb)
        H.update(sb, model=H.Model(), feeds=H.AFTERNOON.plus(fail=['BleepingComputer']))
        u = sb.issue()
        need(u.get('editions') and len(u['editions']) == 2, 'the update still runs', u.get('editions'))
        bc = {n(r[1]) for r in H.MORNING_ROWS['BleepingComputer']}
        need(bc <= links_of_data(u), "the feed's morning items stay", bc - links_of_data(u))
        h = [x for x in u['inputs']['health'] if x.get('name') == 'BleepingComputer']
        hf = [x for x in u['inputs'].get('health_first') or [] if x.get('name') == 'BleepingComputer']
        need(h and h[0].get('error') and hf and not hf[0].get('error'),
             'its Sources line shows its 5 PM state, and the morning reading is kept beside it', (h, hf))


@S.case('update: nothing fetched twice', 'C7')
def _():
    with Sandbox() as sb:
        pages, cves = [], []
        sb.patch(d, 'fetch_page', lambda url, *a, **k: (pages.append(url), H._no_network(url)))
        sb.patch(d.lookups, 'get_json', lambda url, *a, **k: (cves.append(url), H._no_network(url)))
        day(sb)
        p0, c0 = set(pages), set(cves)
        del pages[:], cves[:]
        H.update(sb, model=H.Model())
        need(pages or cves, 'the update reads pages or records for its own new items', (pages, cves))
        need(not set(pages) & p0, 'no article page the morning read is fetched again', sorted(set(pages) & p0)[:4])
        need(not set(cves) & c0, 'no CVE record the morning read is fetched again', sorted(set(cves) & c0)[:4])


# ------------------------------------------------------------------- moves

@S.case('update: a headline pulled off its card', 'B3, Q2')
def _():
    with Sandbox() as sb:
        m = day(sb)
        pre(H.card_with(m, MFA)[1] and H.card_with(m, MFA)[1]['id'] == SONICOS,
            "at 9 AM the SonicWall MFA headline joins the SonicOS card by vendor (today's code)")
        H.update(sb, model=H.Model())
        u = sb.issue()
        c = H.card_with(u, MFA)[1]
        need(not c or c['id'] != SONICOS, 'a second SonicWall story (SMA) undoes the join')
        mv = [x for x in H.find_moves(u, link=MFA) if x.get('kind') == 'item']
        need(mv and mv[-1].get('before') != mv[-1].get('after') and 'SonicOS' in text_of(mv[-1].get('before')),
             'the move is recorded with before and after', u.get('moves'))
        r = H.headline(u, MFA) or {}
        need('SonicWall SonicOS' in text_of(r.get('moved')) and same_time((r.get('moved') or {}).get('at'), T_UPDATE),
             'and the headline carries it: moved from the SonicWall SonicOS card at 5:02 PM', r.get('moved'))


@S.case('update: a lane moved up', 'B4')
def _():
    with Sandbox() as sb:
        m = day(sb)
        pre(H.lane_of_story(m, IVANTI) == 'New flaws', 'Ivanti EPMM sits under New flaws at 9 AM (today\'s code)')
        H.update(sb, model=H.Model())
        u = sb.issue()
        need(H.lane_of_story(u, IVANTI) == 'Reported exploitation', "SecurityWeek's 6 PM attack report moves it up",
             H.lane_of_story(u, IVANTI))
        mv = [x for x in H.find_moves(u, story=IVANTI) if x.get('kind') == 'story']
        need(mv and 'New flaws' in text_of(mv[-1].get('before')) and 'Reported exploitation' in
             text_of(mv[-1].get('after')), 'recorded as a story move', u.get('moves'))
        h = H.holder_of_story(u, IVANTI) or {}
        need((h.get('moved') or {}).get('from') == 'New flaws', 'its card says where it came from', h.get('moved'))
        need('SecurityWeek' in text_of(h.get('evidence') or h.get('notes')), "and its reasons name the outlet")


@S.case('update: a post that moves a lane', 'E1')
def _():
    with Sandbox() as sb:
        m = day(sb)
        pre(H.lane_of_story(m, GRAFANA) == 'New flaws', 'Grafana sits under New flaws at 9 AM (today\'s code)')
        H.update(sb, model=H.Model())
        u = sb.issue()
        need(H.lane_of_story(u, GRAFANA) == 'Reported exploitation', "Kevin Beaumont's post moves it up",
             H.lane_of_story(u, GRAFANA))
        need([x for x in H.find_moves(u, story=GRAFANA) if x.get('kind') == 'story'],
             'this counts as a move', u.get('moves'))
        need((H.holder_of_story(u, GRAFANA) or {}).get('moved'), 'and its row carries the mark')
        need((u.get('editions') or [{}])[-1].get('moved') == len(H.moved_marks(u)),
             "the update's moved count is the number of marks set",
             ((u.get('editions') or [{}])[-1].get('moved'), len(H.moved_marks(u))))


@S.case('update: the second read', 'B5, C6')
def _():
    extra = {'SecurityWeek': [('Zorblax Gizmo%02d CVE-2026-81%02d exploited in attacks' % (k, k),
                               'https://sw.test/zorblax-%02d' % k, 'Attackers exploited it.', at(15, k))
                              for k in range(35)]}
    with Sandbox() as sb:
        m = day(sb)
        was = {v['title']: v['verdict'] for v in m['lane_check']['items']}
        pre(len(was) == 9, "the morning's second read gave 9 verdicts (today's code)", len(was))
        model = H.Model()
        H.update(sb, model=model, feeds=H.AFTERNOON.plus(rows=extra))
        offered = {t for p in model.of('checks') for _, _, t, _ in H.offered(p)}
        need(offered, 'items with no verdict are read')
        need(not offered & set(was), 'no item with a morning verdict is read again', sorted(offered & set(was)))
        need(len(offered) <= summary.READ_MAX_ITEMS, '30 at most, with 35 new items under Reported exploitation',
             len(offered))
        u = sb.issue()
        now = {v['title']: v['verdict'] for v in u['lane_check']['items']}
        need(all(now.get(t) == v for t, v in was.items()), 'morning verdicts stand',
             {t: now.get(t) for t in was if now.get(t) != was[t]})
        runs = u['lane_check'].get('by_run') or []
        need(len(runs) == 2 and runs[0].get('read') == m['lane_check']['read'] and runs[1].get('read') == len(offered),
             "lane_check.by_run gives each run's count", runs)


# ------------------------------------------------------------------- summaries

@S.case('update: same offer, same summary', 'B7, C3')
def _():
    with Sandbox() as sb:
        m = day(sb)
        was = H.summary_of(m, 'https://talos.test/vcenter')
        pre(was, "the vCenter card has a morning summary (today's code)")
        model = H.Model()
        H.update(sb, model=model)
        u = sb.issue()
        need(H.summary_of(u, 'https://talos.test/vcenter') == was, 'a card offered the same items keeps its summary '
             'word for word')
        need(not summary_calls(model, 'VMware vCenter CVE-2026-7012'), 'and no call is made for it')


@S.case('update: a post the summary never sees', 'Q6')
def _():
    with Sandbox() as sb:
        m = day(sb)
        ex, beta = H.summary_of(m, 'https://dr.test/exchange'), H.summary_of(m, 'https://dr.test/beta-backdoor')
        pre(ex and beta, "the Exchange and Beta Plugin cards have morning summaries (today's code)")
        model = H.Model()
        H.update(sb, model=model)
        u = sb.issue()
        posts = [p['source'] for p in (H.card_with(u, 'https://dr.test/exchange')[1] or {}).get('social') or []]
        need('Dark Web Informer, Mastodon' in posts and 'MSNightmare2000, X' in posts,
             'a Dark Web Informer post and an X post join the Exchange card', posts)
        bposts = [p for p in (H.card_with(u, 'https://dr.test/beta-backdoor')[1] or {}).get('social') or []]
        need(any(p.get('ai_match') for p in bposts), 'an AI-matched post joins the Beta Plugin card', bposts)
        need(H.summary_of(u, 'https://dr.test/exchange') == ex and H.summary_of(u, 'https://dr.test/beta-backdoor')
             == beta, 'both summaries are left alone')
        need(not summary_calls(model, 'Microsoft Exchange CVE-2026-7011') and not summary_calls(model, 'Beta Plugin'),
             'and neither card is drafted again')


@S.case('update: a changed card', 'C1')
def _():
    with Sandbox() as sb:
        day(sb)
        model = H.Model()
        H.update(sb, model=model)
        u = sb.issue()
        need(summary_calls(model, 'FortiWeb'), 'the FortiWeb card, offered new items, is drafted again')
        sm = H.summary_of(u, 'https://bc.test/fortiweb-patch') or {}
        need(sm.get('sentences') and same_time(sm.get('at'), T_UPDATE), "and its summary carries the update's time",
             {k: sm.get(k) for k in ('at', 'before')})


@S.case('update: new and failed cards', 'C2, C4')
def _():
    with Sandbox() as sb:
        m = day(sb, H.Model(fail={'summary': lambda p: H.draft_error() if 'vCenter' in p else None}))
        pre(H.summary_of(m, 'https://talos.test/vcenter') is None, "the vCenter summary failed at 9 AM (today's code)")
        model = H.Model()
        H.update(sb, model=model)
        u = sb.issue()
        ise = H.summary_of(u, 'https://bc.test/ise-disclosed') or {}
        need(ise.get('sentences') and same_time(ise.get('at'), T_UPDATE), 'a new card gets a summary', ise)
        vc = H.summary_of(u, 'https://talos.test/vcenter') or {}
        need(summary_calls(model, 'vCenter') and vc.get('sentences') and same_time(vc.get('at'), T_UPDATE),
             'a morning card whose summary failed is tried again', vc)


@S.case('update: a failed redraft', 'C5, Q7, I2')
def _():
    with Sandbox() as sb:
        m = day(sb)
        fw, so = H.summary_of(m, 'https://bc.test/fortiweb-patch'), H.summary_of(m, 'https://sw.test/sonicos-exploited')
        pre(fw and so and MFA in text_of(so), "the FortiWeb and SonicOS cards have morning summaries, SonicOS's citing "
            "the MFA headline (today's code)", so)
        H.update(sb, model=H.Model(fail={'summary': lambda p: H.draft_error() if ('FortiWeb' in p or 'SonicOS' in p)
                                         else None}))
        u = sb.issue()
        need(H.card_with(u, 'https://bc.test/ise-disclosed')[1], 'the issue is still updated')
        f = H.summary_of(u, 'https://bc.test/fortiweb-patch') or {}
        card = H.card_with(u, 'https://bc.test/fortiweb-patch')[1]
        was = H.card_with(m, 'https://bc.test/fortiweb-patch')[1]
        added = len({r['link'] for r in card['items'] + (card.get('social') or [])} -
                    {r['link'] for r in was['items'] + (was.get('social') or [])})
        b = f.get('before') or {}
        need(f.get('sentences') == fw['sentences'], 'the morning summary stays when the redraft fails', f)
        need(same_time(b.get('drafted'), T_FIRST) and same_time(b.get('at'), T_UPDATE) and b.get('added') == added,
             'labeled with its draft time and the %d items added after it' % added, b)
        s = H.summary_of(u, 'https://sw.test/sonicos-exploited') or {}
        keep = [x for x in so['sentences'] if x['link'] != MFA]
        need(s.get('sentences') == keep, 'minus the sentence that cites the headline no longer on the card',
             s.get('sentences'))


@S.case('update: model calls off', 'C5, I2')
def _():
    with Sandbox() as sb:
        m = day(sb)
        H.update(sb, models=False)
        u = sb.issue()
        need(H.card_with(u, 'https://bc.test/ise-disclosed')[1] and len(u.get('editions') or []) == 2,
             'the issue is still updated')
        for link in ('https://talos.test/vcenter', 'https://bc.test/fortiweb-patch'):
            was, now = H.summary_of(m, link), H.summary_of(u, link) or {}
            need(now.get('sentences') == was['sentences'], 'morning summaries stand: %s' % link, now)
        for sid in ('ai-acme-widget', 'ai-beta-plugin'):
            a = {r['link'] for _, c in H.all_cards(m) if c['id'] == sid for r in c['items']}
            b = {r['link'] for _, c in H.all_cards(u) if c['id'] == sid for r in c['items']}
            need(a and a <= b, "the morning's AI card stands: %s" % sid, sorted(b))
        was = {v['title']: v['verdict'] for v in m['lane_check']['items']}
        now = {v['title']: v['verdict'] for v in u['lane_check']['items']}
        need(all(now.get(t) == v for t, v in was.items()), 'and so do its second-read verdicts')


# ------------------------------------------------------------------- AI cards

@S.case('update: a morning AI card', 'B6, Q8')
def _():
    # Two runs, one proposal each, so the check holds whether a join is judged item by item
    # or the whole proposal falls with one item: first the members plus an item holding the
    # card's term 'Acme Widget', then the members plus one that lacks it.
    with Sandbox() as sb:
        m = day(sb)
        acme = {r['link'] for _, c in H.all_cards(m) if c['id'] == 'ai-acme-widget' for r in c['items']}
        pre(len(acme) == 2, "at 9 AM the AI model groups two Acme Widget items (today's code)")
        H.update(sb, model=H.Model(groups=(['Acme Widget'], ['Beta Plugin'], ['Gamma Portal'])))
        card = next((c for _, c in H.all_cards(sb.issue()) if c['id'] == 'ai-acme-widget'), None)
        need(card, 'the Acme Widget card is kept')
        have = {r['link'] for r in card['items']}
        need(acme <= have, 'it keeps its morning items', sorted(have))
        need(WIDGET_MORE in have, "an update item with every term ('Acme Widget') joins it", sorted(have))
        need(card.get('title') == 'Acme Widget' and (card.get('terms') or ['Acme Widget']) == ['Acme Widget'],
             'the card keeps its own title and terms', (card.get('title'), card.get('terms')))
    with Sandbox() as sb:
        day(sb)
        H.update(sb, model=H.Model(groups=(['Beta Plugin'], ['Gamma Portal']), extra_groups=[
            (['Acme Widget marketplace', 'Trojanized Acme Widget', 'Widget store'], ['Widget'])]))
        card = next((c for _, c in H.all_cards(sb.issue()) if c['id'] == 'ai-acme-widget'), None)
        have = {r['link'] for r in (card or {}).get('items', [])}
        need(card and acme <= have and WIDGET_STORE not in have, "one missing a term ('Widget store breach') does not "
             "join, and the card stays", sorted(have))
    with Sandbox() as sb:
        m = day(sb)
        pre(any(c['id'] == 'ai-delta-crew' for _, c in H.all_cards(m)), "at 9 AM the AI model groups Delta crew "
            "(today's code)")
        H.update(sb, model=H.Model())
        u = sb.issue()
        # rules come first: the new Zyxel story takes a Delta crew headline by vendor, and the card it leaves dissolves
        z = H.card_with(u, DELTA_ZYXEL)[1]
        need(z and z['id'] == ZYXEL and (H.headline(u, DELTA_ZYXEL) or {}).get('moved'),
             'a headline a rule now links to a story leaves its AI card for that story, marked as moved')
        need(not any(c['id'] == 'ai-delta-crew' for _, c in H.all_cards(u)), 'the AI card left with one item dissolves')
        r = H.row_with(u, DELTA_ROUTERS)[1]
        need(r and r.get('moved'), 'and its last item becomes a single row, marked as moved', r)


@S.case('update: a new AI card with a morning row', 'Q8')
def _():
    with Sandbox() as sb:
        m = day(sb)
        pre(H.row_with(m, GAMMA_ROW)[1], "the Gamma Portal breach is a row at 9 AM (today's code)")
        H.update(sb, model=H.Model())
        u = sb.issue()
        c = H.card_with(u, GAMMA_ROW)[1]
        need(c and c['id'].startswith('ai-') and any(r['link'] == GAMMA_NEW for r in c['items']),
             'the morning row and an update item form a new AI card', c and c['id'])
        need((H.headline(u, GAMMA_ROW) or {}).get('moved') and [x for x in H.find_moves(u, link=GAMMA_ROW)],
             'and the row is recorded as moved', H.headline(u, GAMMA_ROW))


@S.case('update: two AI cards never merge', 'Q8')
def _():
    with Sandbox() as sb:
        m = day(sb)
        # both headlines hold 'compromise', so only the two-card rule can drop the proposal
        H.update(sb, model=H.Model(groups=(), extra_groups=[(['Acme Widget marketplace', 'Beta Plugin compromise'],
                                                             ['compromise'])]))
        u = sb.issue()
        dropped = text_of((u.get('ai_groups') or {}).get('dropped_detail'))
        need('would merge two AI cards' in dropped, "a proposal spanning two AI cards is dropped, 'would merge two AI "
             "cards'", dropped[:300])
        for sid in ('ai-acme-widget', 'ai-beta-plugin'):
            a = {r['link'] for _, c in H.all_cards(m) if c['id'] == sid for r in c['items']}
            b = {r['link'] for _, c in H.all_cards(u) if c['id'] == sid for r in c['items']}
            need(a == b, 'and both cards stay as they were: %s' % sid, sorted(b))


# ------------------------------------------------------------------- KEV and the marker

@S.case('update: a KEV listing after 9 AM', 'D1')
def _():
    with Sandbox() as sb:
        m = day(sb)
        H.update(sb, model=H.Model())
        u = sb.issue()
        row = next((r for r in u['kev'] if r['cve'] == 'CVE-2026-7001'), None)
        need(row and same_time(row.get('added_at'), T_UPDATE) and row.get('covered'),
             "the 3 PM listing is in the panel with the update's time and its coverage mark", row)
        c = H.holder_of_story(u, FORTIWEB) or {}
        need(c.get('kev'), 'its card shows the KEV chip', c.get('kev'))
        need(H.lane_of_story(u, FORTIWEB) == H.lane_of_story(m, FORTIWEB) and not H.find_moves(u, story=FORTIWEB),
             'and no lane moves', H.lane_of_story(u, FORTIWEB))


@S.case('update: Investigate today rows', 'D2, D3')
def _():
    with Sandbox() as sb:
        m = day(sb)
        # the PHP KEV story is titled PHP2Shell since names P2 (H.PHP_TITLE)
        pre({r['title'] for r in H.invest_rows(m)} == {H.PHP_TITLE, 'SonicWall SonicOS'},
            "PHP and SonicWall SonicOS read Investigate today at 9 AM (today's code)",
            [r['title'] for r in H.invest_rows(m)])
        H.update(sb, model=H.Model())
        u = sb.issue()
        rows = {r['title']: r for r in H.invest_rows(u)}
        need('Citrix NetScaler' in rows and same_time(rows['Citrix NetScaler'].get('added_at'), T_UPDATE),
             "a story newly at Investigate carries the update's time", rows.get('Citrix NetScaler'))
        need('SonicWall SonicOS' in rows and not stamped(rows['SonicWall SonicOS']), 'a morning row still there carries '
             'none')
        kept = {r['title']: r for r in (u.get('priority') or {}).get('kept') or []}
        need(H.PHP_TITLE not in rows and H.PHP_TITLE in kept, 'PHP, no longer read at Investigate (CISA turned its '
             'compromise check off), is kept', sorted(kept))
        need(kept[H.PHP_TITLE].get('outcome') == priority.WATCH and kept[H.PHP_TITLE].get('reasons'),
             'with its new reading and reasons', kept[H.PHP_TITLE])


@S.case('update: the marker fails at 5 PM', 'D4')
def _():
    with Sandbox() as sb:
        m = day(sb)
        with arrange():
            readings = {sid: s.get('priority') for sid, s in sb.stories().items()}
            morning_rows = sorted(r['title'] for r in H.invest_rows(m))
        sb.patch(d, 'mark_priority', H.raiser(H.Forced('marker down')))
        H.update(sb, model=H.Model())
        u = sb.issue()
        p = u.get('priority') or {}
        need(p.get('error') and same_time(p.get('failed_at'), T_UPDATE), 'the marker is saved as failed at 5:02 PM',
             {k: p.get(k) for k in ('error', 'failed_at')})
        need(sorted(r['title'] for r in p.get('kept') or []) == morning_rows, "the morning's Investigate rows are kept",
             p.get('kept'))
        st = sb.stories()
        need(all(st.get(sid, {}).get('priority') == r for sid, r in readings.items()),
             "and stories.json keeps the morning's readings",
             [sid for sid, r in readings.items() if st.get(sid, {}).get('priority') != r][:5])


@S.case('update: the week in brief', 'C9, F3')
def _():
    with Sandbox() as sb:                               # unchanged: only a Left out item arrives
        m = day(sb)
        pre(m.get('week_brief'), "the morning has a week in brief (today's code)")
        model = H.Model()
        H.update(sb, model=model, feeds=PHISH_ONLY)
        need(sb.issue().get('week_brief') == m['week_brief'] and not model.of('brief'),
             'kept, with no call, when its stories and items are unchanged')
    with Sandbox() as sb:                               # changed
        m = day(sb)
        model = H.Model()
        H.update(sb, model=model)
        w = sb.issue().get('week_brief') or {}
        need(model.of('brief') and w.get('basis') != m['week_brief']['basis'], 'drafted again when they changed')
    with Sandbox() as sb:                               # changed, and the draft fails
        m = day(sb)
        H.update(sb, model=H.Model(fail={'brief': lambda p: H.draft_error()}))
        w = sb.issue().get('week_brief') or {}
        b = w.get('before') or {}
        need(w.get('sentences') == m['week_brief']['sentences'] and same_time(b.get('drafted'), T_FIRST)
             and same_time(b.get('at'), T_UPDATE), 'kept with a label when the draft fails', b)


@S.case('update: nothing new', 'J3, C8')
def _():
    with Sandbox() as sb:
        day(sb)
        with arrange():
            before, lines = sb.hashes(), len(sb.ledger())
        model = H.Model()
        res = H.update(sb, model=model, feeds=H.MORNING)
        need(not model.calls, 'no model call', [k for k, _ in model.calls])
        need(sb.hashes() == before and len(sb.ledger()) == lines, 'no file written and no usage line')
        need(res == 'nothing new' or any(r.get('kind') == 'nothing new' for r in sb.pending()),
             "and the run is logged as 'nothing new'", (res, sb.pending()))


@S.case('update: a second update the same day', 'J2, Q4')
def _():
    with Sandbox() as sb:
        day(sb)
        H.update(sb, model=H.Model())
        first = sb.issue()
        H.update(sb, when=T_UPDATE2, feeds=LATER, model=H.Model())
        u = sb.issue()
        need(same_time((H.headline(u, 'https://bc.test/jenkins') or {}).get('added_at'), T_UPDATE2),
             'the second update stamps its own items with its own time')
        need(same_time((H.headline(u, 'https://reg.test/fortiweb-admins') or {}).get('added_at'), T_UPDATE),
             "the first update's items keep theirs")
        need([e.get('kind') for e in u.get('editions') or []] == ['first', 'update', 'update'],
             'each run is an edition', u.get('editions'))
        need(all(mv in (u.get('moves') or []) for mv in first.get('moves') or []) and first.get('moves'),
             "the first update's moves are kept")
        need(same_time(((H.holder_of_story(u, IVANTI) or {}).get('moved') or {}).get('at'), T_UPDATE),
             "and so are its Moved marks")


@S.case('update: a First posted line from a morning X post', 'E3, Q10')
def _():
    with Sandbox() as sb:
        m = day(sb)
        pre(H.holder_of_story(m, LANGFLOW) is None, "no Langflow story at 9 AM, only MSNightmare2000's X post")
        H.update(sb, model=H.Model())
        u = sb.issue()
        h = H.holder_of_story(u, LANGFLOW) or {}
        need('First posted on X by MSNightmare2000' in text_of(h), 'the story that opens at 5 PM gets its First posted '
             'line from the morning post', h)


# ------------------------------------------------------------------- safety

@S.case('safety: a failed update leaves the morning files byte for byte', 'I1')
def _():
    # plan name: 'safety: a failure before the write leaves the first edition byte for byte'
    points = [('the build', lambda sb: sb.patch(d, 'build_issue', H.raiser(H.Forced('forced failure in the build')))),
              ('the summaries', lambda sb: sb.patch(summary, 'summarize_card',
                                                    H.raiser(H.Forced('forced failure in the summaries')))),
              ('rendering', lambda sb: sb.patch(issue, 'render_daily', H.raiser(H.Forced('forced failure in rendering')))),
              ('the backup', lambda sb: [sb.patch(shutil, f, H.raiser(H.ForcedIO('forced failure in the backup')))
                                         for f in ('copy2', 'copyfile', 'copytree')])]
    for point, force in points:
        with Sandbox() as sb:
            day(sb)
            with arrange():
                before = sb.hashes(protected_only=True)
            force(sb)
            try:
                H.update(sb, model=H.Model())
            except (H.Forced, H.ForcedIO):
                pass
            need(sb.hashes(protected_only=True) == before, 'a failure in %s leaves the issue file, every page, '
                 'stories.json and seen.json byte for byte' % point)
            new = H.AFTERNOON.links() - H.MORNING.links()
            need(not new & H.seen_urls(sb), 'the new items stay unseen after a failure in %s' % point)
            need('forced failure in %s' % point in text_of(sb.pending()), 'the failure in %s reaches the run log '
                 'through runs-pending.jsonl' % point, sb.pending())


@S.case('safety: the backup comes first', 'H1, H5')
def _():
    with Sandbox(env={'DIGEST_BACKUP_DIR': None}) as sb:
        outside = sb.path('outside')
        os.environ['DIGEST_BACKUP_DIR'] = outside
        day(sb)
        with arrange():
            morning = {k: v for k, v in H.files_under(sb.root).items()
                       if k.startswith('digests/') or k.startswith('state/issues/')
                       or k in ('state/stories.json', 'state/seen.json', 'state/usage.jsonl')}
        folder = sb.path('state', 'backups', BACKUP)
        ready = lambda: os.path.exists(os.path.join(folder)) and any(
            v == morning['state/issues/%s.json' % DAY] for v in H.files_under(folder).values())
        order = []
        real = os.replace

        def watch(src, dst):
            k = os.path.relpath(os.path.abspath(dst), sb.root).replace(os.sep, '/')
            if k in morning:
                order.append((k, ready()))
            return real(src, dst)
        sb.patch(os, 'replace', watch)

        class Watching(H.Model):
            def __call__(self, prompt, max_tokens, **kw):
                if not self.calls:
                    order.append(('first model call', ready()))
                return H.Model.__call__(self, prompt, max_tokens, **kw)
        H.update(sb, model=Watching())
        need(order and all(ok for _, ok in order), 'the first edition is in state/backups/%s before any model call or '
             'write' % BACKUP, [k for k, ok in order if not ok][:4])
        after = H.files_under(sb.root)
        kept = H.files_under(folder)
        replaced = [k for k, v in morning.items() if after.get(k) != v]
        need(replaced, 'the update replaced files')
        must = set(replaced) | {'state/issues/%s.json' % DAY, 'state/stories.json', 'state/seen.json', 'state/usage.jsonl'}
        missing = [k for k in sorted(must) if not any(os.path.basename(p) == os.path.basename(k) and v == morning[k]
                                                      for p, v in kept.items())]
        need(not missing, 'every file the update replaced is in the backup as it was', missing[:5])
        ext = H.files_under(os.path.join(outside, 'backups', BACKUP))
        need(ext == kept, 'and a copy is in DIGEST_BACKUP_DIR/backups/%s' % BACKUP, sorted(ext)[:5])
        need(not [k for k in after if k.startswith('digests/') and 'backup' in k], 'no backup lives under digests/')


@S.case('safety: no backup, no update', 'H2')
def _():
    with Sandbox() as sb:
        day(sb)
        with arrange():
            with open(sb.path('state', 'backups'), 'w') as f:      # a file where the backups folder goes
                f.write('in the way')
            before = sb.hashes(protected_only=True)
        pages = []
        sb.patch(d, 'fetch_page', lambda url, *a, **k: (pages.append(url), H._no_network(url)))
        model = H.Model()
        try:
            H.update(sb, model=model)
        except OSError:
            pass
        need(not model.calls and not pages, 'a backup that cannot be made stops the update before any model call or '
             'page fetch', ([k for k, _ in model.calls], pages[:2]))
        need(sb.hashes(protected_only=True) == before, 'and before any write')
        need(not (H.AFTERNOON.links() - H.MORNING.links()) & H.seen_urls(sb), 'its items stay unseen')
        need('backup' in text_of(sb.pending()), 'and the log says why', sb.pending())


@S.case('safety: the outside copy fails', 'H3')
def _():
    with Sandbox() as sb:
        day(sb)
        with arrange():
            with open(sb.path('blocker'), 'w') as f:
                f.write('a file where a folder should be')
            os.environ['DIGEST_BACKUP_DIR'] = sb.path('blocker', 'inside')
        H.update(sb, model=H.Model())
        u = sb.issue()
        need(len(u.get('editions') or []) == 2 and H.card_with(u, 'https://bc.test/ise-disclosed')[1],
             'a failed copy into DIGEST_BACKUP_DIR does not stop the update')
        need(BACKUP in sb.backups(), 'the backup under state/ is made')
        e = H.latest_run(sb)
        need(e.get('kind') == 'update' and ('backup_error' in e or 'DIGEST_BACKUP_DIR' in text_of(e)),
             'and the failed copy is in the run log', e)


@S.case('safety: the first edition pointer', 'H4, H6')
def _():
    with Sandbox() as sb:
        day(sb)
        H.update(sb, model=H.Model())
        need(BACKUP in str(sb.issue().get('first_edition_backup')), 'the issue names the folder that holds its first '
             'edition', sb.issue().get('first_edition_backup'))
        H.update(sb, when=T_UPDATE2, feeds=LATER, model=H.Model())
        need(BACKUP in str(sb.issue().get('first_edition_backup')), 'a second update keeps that name',
             sb.issue().get('first_edition_backup'))
        need(BACKUP in sb.backups() and BACKUP2 in sb.backups(), 'and both backup folders remain', sb.backups())


@S.case('safety: an update stopped mid-write', 'I4')
def _():
    with Sandbox() as sb:
        day(sb)
        real, done = os.replace, []

        def stop_after_issue(src, dst):
            if done:
                raise H.Stopped()
            out = real(src, dst)
            if os.path.normcase(os.path.abspath(dst)) == os.path.normcase(os.path.abspath(sb.issue_path())):
                done.append(dst)
            return out
        sb.patch(os, 'replace', stop_after_issue)
        try:
            H.update(sb, model=H.Model())
        except H.Stopped:
            pass
        os.replace = real
        need(done, 'the update replaced the issue file before it was stopped')
        sb.run(when=T_NEXT, feeds=NEXT_MORNING)
        need(os.path.exists(sb.issue_path('2026-11-19')), "the next morning's issue is made")
        both = links_of_data(sb.issue(DAY)) & links_of_data(sb.issue('2026-11-19'))
        need(not both, "no item is in two days' issues", sorted(both)[:4])


# ------------------------------------------------------------------- replay

def remade_off(html):
    span = H.element_with(html, 'Remade', 'span')
    return html.replace(span, '') if span else html


@S.case('replay: a replay of a two-run day rebuilds it once and matches', 'G3, A9')
def _():
    # plan name: 'replay: a two-run day'
    with Sandbox() as sb:
        day(sb)
        H.update(sb, model=H.Model())
        saved, page = sb.issue(), sb.page()
        real, calls = d.build_issue, []

        def spy(*a, **k):
            calls.append(k)
            return real(*a, **k)
        sb.patch(d, 'build_issue', spy)
        rc = sb.run(['--replay', DAY, '--no-summary'], when=T_UPDATE + timedelta(hours=2))
        need(rc == 0 and len(calls) == 1 and calls[0].get('update'), 'the replay builds the two-run day once, as an '
             'update', (rc, len(calls)))
        again = sb.issue()
        need({k: v for k, v in again.items() if k != 'replayed'} == {k: v for k, v in saved.items() if k != 'replayed'},
             'and gives back exactly the issue the update made, marks included')
        need(remade_off(sb.page()) == page, 'and its page, apart from the replay line')


@S.case('replay: a one-run day', 'G4')
def _():
    with Sandbox() as sb:
        day(sb)
        with arrange():
            before = sb.issue(DAY_BEFORE)
        H.update(sb, model=H.Model())
        sb.run(['--replay', DAY_BEFORE, '--no-summary'], when=T_UPDATE + timedelta(hours=2))
        again = sb.issue(DAY_BEFORE)
        need({k: v for k, v in again.items() if k != 'replayed'} == before, 'a day with one run replays exactly as '
             'before, beside a day that had an update')
        need(again.get('replayed') and 'against' not in again['replayed'] and not
             {'editions', 'moves', 'first_edition_backup'} & set(again), 'with none of the update fields')


@S.case('replay: a replay, then an update', 'G6')
def _():
    k2 = copy.deepcopy(H.KEYS)
    k2['lanes']['negation_patterns'].append(r'\brumou?red to be exploited\b')
    with Sandbox() as sb:
        day(sb)
        with arrange():
            sb.patch(d, 'utcnow', lambda: T_FIRST + timedelta(hours=1))
            d.replay(DAY_BEFORE, k2, H.PROFILE, models=False, log=lambda *a: None)
            replayed = sb.issue()
        pre('Reported as exploited earlier' not in text_of(H.headline(replayed, 'https://bc.test/openfire-patch')),
            "a rule change replayed from Nov 17 drops Openfire's earlier attack report (today's code)")
        H.update(sb, model=H.Model(), keys=k2)
        u = sb.issue()
        need(u['inputs']['prior'] == replayed['inputs']['prior'], "the update builds on the replay's starting story "
             "state")
        need('Reported as exploited earlier' not in text_of(H.headline(u, 'https://bc.test/openfire-patch')),
             'and on the replayed issue: Openfire stays as the replay left it')


@S.case('replay: the comparison point', 'G5')
def _():
    with Sandbox() as sb:
        day(sb)
        H.update(sb, model=H.Model())
        sb.run(['--replay', DAY, '--no-summary'], when=T_UPDATE + timedelta(hours=3))
        r = sb.issue().get('replayed') or {}
        need(same_time(r.get('against'), T_UPDATE), 'a replay of a two-run day counts moves from the issue as last '
             'published, and records that time (5:02 PM)', r.get('against'))


# ------------------------------------------------------------------- records

@S.case("records: the update's usage line", 'K1, spec 9.2 item 7')
def _():
    with Sandbox() as sb:
        day(sb, H.Model(fail={'summary': lambda p: H.draft_error() if 'vCenter' in p else None}))
        with arrange():
            lines = len(sb.ledger())
        model = H.Model()
        H.update(sb, model=model)
        ledger = sb.ledger()
        need(len(ledger) == lines + 1, 'the update writes one usage line', len(ledger) - lines)
        last = ledger[-1]
        need(last.get('run') == 'daily' and last.get('edition') == 'update', "it says edition 'update'",
             {k: last.get(k) for k in ('run', 'edition')})
        calls = sum(m.get('calls', 0) for s in last.get('steps', []) if s.get('step') == 'summary'
                    for m in (s.get('models') or {}).values())
        sm = H.latest_run(sb).get('summaries') or {}
        want = sm.get('new_cards', -1) + sm.get('changed_cards', -1) + sm.get('retried', -1)
        need(calls == want == len(model.of('summary')), 'its summary calls equal new cards plus changed cards plus '
             'retries', (calls, sm, len(model.of('summary'))))


@S.case("records: the update's log entry", 'G7, K2')
def _():
    with Sandbox() as sb:
        day(sb)
        H.update(sb, model=H.Model())
        e = H.latest_run(sb)
        ed = (sb.issue().get('editions') or [{}])[-1]
        need(e.get('kind') == 'update', "it says 'update'", e)
        need(all(isinstance(e.get(k), int) and e.get(k) == ed.get(k) for k in ('added', 'new_stories', 'cards_changed',
                                                                               'moved')), 'with its counts', e)
        need(BACKUP in str(e.get('backup')), 'its backup folder', e.get('backup'))
        need(e.get('kev_release') == H.KEV_RELEASE_AFTERNOON, 'and the KEV release time', e.get('kev_release'))
        need(set(e.get('summaries') or {}) >= {'new_cards', 'changed_cards', 'retried', 'drafted', 'kept', 'fallback'}
             and e.get('grouping') in ('kept', 'called') and 'read' in (e.get('second_read') or {})
             and e.get('week_brief') in ('kept', 'drafted', 'fallback'), 'and its summary, grouping, second read and '
             'brief records', {k: e.get(k) for k in ('summaries', 'grouping', 'second_read', 'week_brief')})


# ------------------------------------------------------------------- the code review of 2026-11-18

FW = 'https://bc.test/fortiweb-patch'
SONICOS_PAGE = 'https://sw.test/sonicos-exploited'
ISE_KEV_ENTRY = H.kev_entry('CVE-2026-7050', 'Cisco', 'ISE', DAY, 'Cisco ISE Improper Access Control Vulnerability')
CISCO_WARN = 'https://reg.test/cisco-warns'
# a KEV entry joined to a Cisco headline by vendor at 9 AM; a second Cisco story undoes the join at 5 PM
ISE_MORNING = H.MORNING.plus(rows={'The Register': [('Cisco warns of flaw exploited in attacks', CISCO_WARN,
                                                    'Attackers exploited a flaw in Cisco ISE deployments.', at(11))]},
                             kev=H.kev_json([H.OLD_KEV, H.PHP_KEV, ISE_KEV_ENTRY], '2026-11-18T13:05:12.345Z',
                                            '2026.11.18'))
ISE_AFTERNOON = ISE_MORNING.plus(rows={'SecurityWeek': [('Cisco ASA CVE-2026-7099 exploited in attacks',
                                                         'https://sw.test/cisco-asa', 'Attackers exploited Cisco ASA '
                                                         'firewalls.', at(18))]})
GIZMO_LATER = H.AFTERNOON.plus(rows={'BleepingComputer': [
    ('Gizmo Portal breach exploited by attackers', 'https://rec.test/gizmo', 'Attackers exploited the Gizmo Portal.',
     at(22, 40))]})


def update_locked(sb, when=T_UPDATE, feeds=H.AFTERNOON, model=None):
    """The update run through locked(), as PR 3's main() will run it: locked() logs a
    failure the update did not log itself. Returns locked()'s exit code."""
    d.utcnow = lambda: when
    summary.make_drafter = lambda: (model if model is not None else H.Model(), None)
    del d.RUN_USAGE[:]
    old = d.load_issue(when.strftime('%Y-%m-%d'))
    buf, real = io.StringIO(), sys.stdout
    sys.stdout = buf
    try:
        fetched = H.fetch_like_main(sb, when, feeds)
        return d.locked('daily', lambda ctl: d.run_update(old, fetched['items'], fetched, H.main_args(), H.KEYS,
                                                          H.PROFILE, ctl['now'], ctl))
    finally:
        sys.stdout = real
        sb.out.append(buf.getvalue())


@S.case('review: a KEV entry its card no longer shows', 'review F1, B2, B3')
def _():
    with Sandbox() as sb:
        m = day(sb, feeds=ISE_MORNING)
        kev = [i['link'] for i in m['inputs']['kev_items'] if (i.get('kev') or {}).get('cve') == 'CVE-2026-7050']
        pre(kev and (H.card_with(m, kev[0])[1] or {}).get('id') == 'cve-2026-7050' and
            any(r['cve'] == 'CVE-2026-7050' for r in m['kev']),
            "at 9 AM the Cisco ISE KEV entry is a headline on the ISE card and a row in the KEV panel (today's code)")
        rc = H.update(sb, feeds=ISE_AFTERNOON, model=H.Model())
        u = sb.issue()
        need(rc == 0 and len(u.get('editions') or []) == 2, 'an entry that leaves its card for the KEV panel alone is '
             'still on the page, so the update is not refused', (rc, sb.pending()[-1:]))
        need(not H.card_with(u, kev[0])[1], 'the ISE card no longer shows it (a second Cisco story undid the join)')
        mv = [x for x in H.find_moves(u, link=kev[0]) if x.get('kind') == 'item']
        need(mv and 'Cisco ISE card' in text_of(mv[-1].get('before')) and 'card' not in text_of(mv[-1].get('after'))
             and 'KEV' in text_of(mv[-1].get('after')), 'the move off the card into the KEV panel is recorded',
             u.get('moves'))
        row = next((r for r in u['kev'] if r['cve'] == 'CVE-2026-7050'), {})
        need('Cisco ISE card' in text_of(row.get('moved')) and same_time((row.get('moved') or {}).get('at'), T_UPDATE),
             'and its KEV panel row carries the mark: moved from the Cisco ISE card at 5:02 PM', row)
        need((u.get('editions') or [{}])[-1].get('moved') == len(H.moved_marks(u)), "the update's moved count "
             "includes it", ((u.get('editions') or [{}])[-1].get('moved'), len(H.moved_marks(u))))
    with Sandbox() as sb:                               # the panel is a place to go to, not one to be lost from
        glpi = H.kev_entry('CVE-2026-7060', 'Teclib', 'GLPI', DAY, 'Teclib GLPI SQL Injection Vulnerability')
        m = day(sb, feeds=H.MORNING.plus(kev=H.kev_json([H.OLD_KEV, H.PHP_KEV, glpi], '2026-11-18T13:05:12.345Z',
                                                        '2026.11.18')))
        pre(any(r['cve'] == 'CVE-2026-7060' for r in m['kev']), "at 9 AM a GLPI KEV entry no outlet covers is in the "
            "KEV panel (today's code)")
        rc = H.update(sb, model=H.Model())                # the 5 PM KEV list no longer has it
        need(rc == 0 and len(sb.issue().get('editions') or []) == 2, 'an entry the panel alone showed, missing from '
             'the 5 PM KEV list, does not stop the update', (rc, sb.pending()[-1:]))
    with Sandbox() as sb:
        day(sb)
        sb.patch(d, 'check_first_edition', lambda old, data: [('The Register', 'https://reg.test/forced-loss')])
        model = H.Model()
        rc = H.update(sb, model=model)
        need(rc == 1 and 'would lose' in text_of(sb.pending()), 'a rebuild that would lose an item is refused',
             (rc, sb.pending()[-1:]))
        need(not model.of('summary') and not model.of('brief'), 'before any summary or week in brief call',
             [k for k, _ in model.calls])


@S.case('review: a failed update is logged once under the lock', 'review F2, I1')
def _():
    points = [('the build', lambda sb: sb.patch(d, 'build_issue', H.raiser(H.Forced('forced failure in the build'))),
               'forced failure in the build'),
              ('a lost lock', lambda sb: sb.patch(d, 'hold_lock', H.raiser(d.LostLock('lost the lock: forced'))),
               'lost the lock')]
    for point, force, words in points:
        with Sandbox() as sb:
            day(sb)
            force(sb)
            try:
                update_locked(sb)
            except H.Forced:
                pass
            failed = [r for r in sb.pending() if r.get('kind') == 'failed']
            need(len(failed) == 1, 'a failure in %s run through locked() is logged once' % point,
                 [r.get('reason') for r in failed])
            need(words in failed[0].get('reason', ''), 'and says what happened: %s' % words, failed[0].get('reason'))
            if point == 'a lost lock':
                need(failed[0]['reason'].startswith('lost the lock'), "a lost lock keeps its own wording, not 'the "
                     "update failed'", failed[0]['reason'])


@S.case('review: a fallback summary is retried at the next update', 'review F3, C4, C5')
def _():
    with Sandbox() as sb:
        day(sb)
        H.update(sb, model=H.Model(fail={'summary': lambda p: H.draft_error() if 'FortiWeb' in p else None}))
        first = H.summary_of(sb.issue(), FW) or {}
        pre(first.get('before'), "the first update keeps FortiWeb's morning summary with a label when its redraft fails "
            "(C5)", first)
        model = H.Model()
        H.update(sb, when=T_UPDATE2, feeds=LATER, model=model)
        s = H.summary_of(sb.issue(), FW) or {}
        need(summary_calls(model, 'FortiWeb'), 'a second update with a working model asks for it again')
        need(s.get('sentences') and not s.get('before') and same_time(s.get('at'), T_UPDATE2),
             "and the card gets the new summary, stamped with the second update's time", s)
        sm = H.latest_run(sb).get('summaries') or {}
        need(sm.get('retried', 0) >= 1 and sm.get('drafted', 0) >= 1, 'counted as a retry', sm)


@S.case('review: a redraft that keeps no sentence', 'review note 4, C5, Q7')
def _():
    class NoSentence(H.Model):
        def __call__(self, prompt, max_tokens, **kw):
            ans = H.Model.__call__(self, prompt, max_tokens, **kw)
            if self.kind(prompt, kw) == 'summary' and 'FortiWeb' in prompt:
                ans = [{'text': 'FortiWeb admins should patch now.', 'source': 99}]   # cites no offered item
            return ans
    with Sandbox() as sb:
        m = day(sb)
        fw = H.summary_of(m, FW)
        pre(fw and fw.get('sentences'), "the FortiWeb card has a morning summary (today's code)")
        H.update(sb, model=NoSentence())
        s = H.summary_of(sb.issue(), FW) or {}
        need(s.get('sentences') == fw['sentences'] and s.get('before'), 'a redraft whose every sentence fails the check '
             'counts as failed: the morning summary stays, labeled', s)
        sm = H.latest_run(sb).get('summaries') or {}
        need(sm.get('fallback', 0) >= 1, 'counted as a fallback, not a draft', sm)


@S.case('review: a verdict the quote check dropped is not read again', 'review F4, C6, C7')
def _():
    with Sandbox() as sb:
        pages = []
        sb.patch(d, 'fetch_page', lambda url, *a, **k: (pages.append(url), H._no_network(url)))
        m = day(sb, H.Model(misquote=['SonicOS CVE-2026-7003 exploited']))
        pre('SonicWall SonicOS CVE-2026-7003' in text_of(m['lane_check'].get('dropped')) and SONICOS_PAGE in pages,
            "at 9 AM the quote check drops the SonicOS verdict, its page read (the stand-in model misquotes it)",
            m['lane_check'].get('dropped'))
        del pages[:]
        model = H.Model()
        H.update(sb, model=model)
        offered = {t for p in model.of('checks') for _, _, t, _ in H.offered(p)}
        need(offered and not any('SonicOS CVE-2026-7003' in t for t in offered), 'the update reads its own items, not '
             'one whose morning verdict the quote check dropped', sorted(offered))
        need(SONICOS_PAGE not in pages, 'nor fetches its page again', pages)
        lc = sb.issue()['lane_check']
        need([x['title'] for x in lc['dropped']] == [x['title'] for x in m['lane_check']['dropped']],
             'the drop is saved once', lc['dropped'])
        need(lc.get('read') == len({(v['source'], v['link']) for v in lc['items']}) + 1
             == sum(r.get('read', 0) for r in lc.get('by_run') or []),
             "and 'read' counts each item once: every verdict, plus the dropped one", (lc.get('read'), lc.get('by_run')))


@S.case("review: another outlet's same headline as a dropped verdict is still read", 'review recheck, F4, C6')
def _():
    title = 'SonicWall SonicOS CVE-2026-7003 exploited in attacks'
    same = H.AFTERNOON.plus({'The Register': [(title, 'https://reg.test/sonicos-same', 'SonicOS firewalls hit again.',
                                              H.at(18, 20))]})
    with Sandbox() as sb:
        m = H.morning(sb, model=H.Model(misquote=[title]))
        pre(title in text_of(m['lane_check'].get('dropped')), 'at 9 AM the quote check drops the SonicOS verdict',
            m['lane_check'].get('dropped'))
        model = H.Model()
        H.update(sb, feeds=same, model=model)
        offered = {(s, t) for p in model.of('checks') for _, s, t, _ in H.offered(p)}
        need(any(t == title for _, t in offered), "the update reads The Register's item with the same headline: a "
             'drop names only a title, and no earlier run can have dropped an item this run added', sorted(offered))
        lc = sb.issue()['lane_check']
        need([v for v in lc['items'] if v['link'] == 'https://reg.test/sonicos-same'],
             'and its verdict is saved', lc['items'])


@S.case('review: a second update piles nothing up', 'review F4, J2, Q8')
def _():
    mk = lambda: H.Model(groups=(), extra_groups=[(['Acme Widget marketplace', 'Beta Plugin compromise'],
                                                   ['compromise'])], misquote=['Ivanti EPMM'])
    with Sandbox() as sb:
        day(sb)
        H.update(sb, model=mk())
        a = sb.issue()
        merge = lambda x: [g for g in (x.get('ai_groups') or {}).get('dropped_detail') or []
                           if g.get('why') == 'would merge two AI cards']
        need(len(merge(a)) == 1 and 'Ivanti EPMM' in text_of(a['lane_check'].get('dropped')),
             'the first update drops a proposal spanning two AI cards, and the Ivanti verdict on its quote',
             (merge(a), a['lane_check'].get('dropped')))
        model = mk()
        H.update(sb, when=T_UPDATE2, feeds=GIZMO_LATER, model=model)
        b = sb.issue()
        need(model.of('groups'), "the second update's new item changes the grouping offer, so the model is asked again")
        need(len(merge(b)) == 1 and b['ai_groups'].get('dropped') == a['ai_groups'].get('dropped'),
             'the proposal it drops again is saved once', ((b.get('ai_groups') or {}).get('dropped'), merge(b)))
        need(b['lane_check'].get('dropped') == a['lane_check'].get('dropped'), "the Ivanti verdict is not read and "
             "dropped again", b['lane_check'].get('dropped'))
        nf = [(x['source'], x['title']) for x in b['lane_check'].get('not_fetched') or []]
        need(len(nf) == len(set(nf)), 'no page not fetched is listed twice', nf)
        runs = b['lane_check'].get('by_run') or []
        need(b['lane_check'].get('read') == a['lane_check'].get('read') + (runs[-1].get('read', -1) if runs else -1),
             "'read' grows only by what the second update read", (a['lane_check'].get('read'),
                                                                  b['lane_check'].get('read'), runs))


@S.case('review: a replay of a two-run day with a dropped verdict', 'review F4, G3')
def _():
    with Sandbox() as sb:
        day(sb)
        H.update(sb, model=H.Model(misquote=['Ivanti EPMM']))
        saved = sb.issue()
        pre('Ivanti EPMM' in text_of(saved['lane_check'].get('dropped')), 'the update drops the Ivanti verdict on its '
            'quote (the stand-in model misquotes it)', saved['lane_check'].get('dropped'))
        sb.run(['--replay', DAY, '--no-summary'], when=T_UPDATE + timedelta(hours=2))
        again = sb.issue()
        need({k: v for k, v in again.items() if k != 'replayed'} == {k: v for k, v in saved.items() if k != 'replayed'},
             'a replay with model calls off gives back the issue, the dropped item not listed as unread',
             (again['lane_check'].get('not_read'), saved['lane_check'].get('not_read')))
        model = H.Model(misquote=['Ivanti EPMM'])
        sb.run(['--replay', DAY], when=T_UPDATE + timedelta(hours=3), model=model)
        lc = sb.issue()['lane_check']
        need(not model.of('checks'), 'a replay with model calls on reads nothing again', len(model.of('checks')))
        need(lc == saved['lane_check'], 'and gives back the second read as saved: nothing dropped, unfetched or counted '
             'twice', {k: (lc.get(k), saved['lane_check'].get(k)) for k in lc if lc.get(k) != saved['lane_check'].get(k)})


@S.case('review: a replay of a two-run day whose marker failed', 'review F5, D4, G3')
def _():
    with Sandbox() as sb:
        day(sb)
        real = sb.patch(d, 'mark_priority', H.raiser(H.Forced('marker down')))
        H.update(sb, model=H.Model())
        saved = sb.issue()
        pre((saved.get('priority') or {}).get('kept'), 'the failed marker keeps the morning rows at the update (D4)')
        sb.run(['--replay', DAY, '--no-summary'], when=T_UPDATE + timedelta(hours=2))
        p = sb.issue().get('priority') or {}
        need(p == saved['priority'], 'a replay whose marker fails again keeps the rows the update kept, and when it '
             'failed', {k: (p.get(k), saved['priority'].get(k)) for k in ('error', 'failed_at', 'kept')})
        d.mark_priority = real
        sb.run(['--replay', DAY, '--no-summary'], when=T_UPDATE + timedelta(hours=3))
        p = sb.issue().get('priority') or {}
        need(not p.get('error') and H.invest_rows(sb.issue()), 'a replay whose marker reads again has its own rows',
             p.get('error'))
        need(not p.get('kept'), "and none kept from the failed marker", p.get('kept'))


@S.case('review: nothing new, but seen.json lost items the issue holds', 'review F6, J3')
def _():
    with Sandbox() as sb:
        m = day(sb)
        with arrange():
            lost = sorted({n(i['link']) for i in m['inputs']['items']} & H.MORNING_LINKS)[:3]
            st = sb.state()
            st['seen_urls'] = [u for u in st['seen_urls'] if u not in lost]
            sb.write_state(st)
            before = sb.hashes()
        pre(len(lost) == 3, "three of the morning's items are in its issue (today's code)", lost)
        model = H.Model()
        H.update(sb, model=model, feeds=H.MORNING)
        need(not model.calls and sb.hashes() == before, 'no call and nothing written', [k for k, _ in model.calls])
        e = [r for r in sb.pending() if r.get('kind') == 'nothing new']
        need(e and e[-1].get('in_issue_not_seen') == 3, "the 'nothing new' entry counts the items in the day's issue "
             "that seen.json does not list", e[-1:])
        note = io.open(d.PROBLEM_FILE, encoding='utf-8').read() if os.path.exists(d.PROBLEM_FILE) else ''
        need('seen.json' in note and '3 item' in note, 'and a note on the Desktop names it', note[-300:])
        need(not set(lost) & H.seen_urls(sb), 'they are not marked seen, which would be a write')


@S.case('review: a research layer failure reaches the run log', 'review, layer_error')
def _():
    def first_edition(sb, layer_down):
        with arrange():
            sb.run(when=H.T_BEFORE, feeds=H.BEFORE, model=H.Model())
        if layer_down:
            sb.patch(d.research, 'load_layer', H.raiser(H.Forced('layer down')))
        rc = sb.run(when=T_FIRST, feeds=H.MORNING, model=H.Model())
        return rc, sb.issue(), sb.page()
    with Sandbox() as plain:
        _, issue0, page0 = first_edition(plain, False)
    with Sandbox() as sb:
        rc, issue1, page1 = first_edition(sb, True)
        e = H.latest_run(sb)
        need(rc == 0 and 'layer down' in str(e.get('layer_error')), "the 9 AM run's log entry says the research layer "
             "failed ('layer_error')", e.get('layer_error'))
        need(issue1 == issue0 and page1 == page0, 'and its saved issue and page are as with the layer off')
        H.update(sb, model=H.Model())
        e = H.latest_run(sb)
        need(e.get('kind') == 'update' and 'layer down' in str(e.get('layer_error')), "so does the update's",
             e.get('layer_error'))


@S.case('review: the backup holds only what the update rewrites', 'review note 3, H1')
def _():
    with Sandbox() as sb:
        day(sb)
        written, real = [], d.commit

        def spy(files, *a, **k):
            written.extend(os.path.relpath(os.path.abspath(f[0]), sb.root).replace(os.sep, '/') for f in files)
            return real(files, *a, **k)
        sb.patch(d, 'commit', spy)
        # a saved issue last week (Saturday Nov 14), whose daily page the update now rewrites
        prior = json.load(io.open(sb.path('state', 'issues', '%s.json' % H.DAY_BEFORE), encoding='utf-8'))
        prior['date'] = '2026-11-14'
        with io.open(sb.path('state', 'issues', '2026-11-14.json'), 'w', encoding='utf-8') as f:
            json.dump(prior, f)
        with io.open(sb.path('digests', '2026-11-14.html'), 'w', encoding='utf-8') as f:
            f.write('<p>last week</p>')
        before = set('digests/' + k for k in H.files_under(sb.path('digests')))
        H.update(sb, model=H.Model())
        kept = H.files_under(sb.path('state', 'backups', BACKUP))
        pages = [k for k in kept if k.startswith('digests/')]
        need(pages and not [k for k in pages if k not in written], 'every page in the backup is one the update '
             'rewrote', [k for k in pages if k not in written][:5])
        # code review, 2026-12-01: a run rewrites last week's dailies too, so the backup must hold them
        lost = sorted(k for k in written if k.startswith('digests/') and k in before and k not in pages)
        need('digests/2026-11-14.html' in written and not lost,
             'every existing page the update rewrote, last week\'s daily included, is in the backup', lost[:5])


if __name__ == '__main__':
    sys.exit(S.run(sys.argv[1] if len(sys.argv) > 1 else None))
