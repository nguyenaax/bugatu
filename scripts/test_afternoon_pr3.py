#!/usr/bin/env python3
"""Checks for the afternoon update, PR 3: the pages, the switch-over in main() and the desk
(the afternoon update's plan, section 10). Each runs main() the way the
scheduled task does, at 9:00 AM ET and again at 5:02 PM ET on 2026-11-18.

Written before the code on 2026-11-18 as afternoon_pr3_checks.py, when every check failed
because a second run on the same day was turned away; renamed test_afternoon_pr3.py with
PR 3's code, so .github/run_tests.py runs it. The plan puts the desk and layer checks in
test_research.py; they stay here beside the rest of PR 3's. Run it by hand from this
folder:

    python test_afternoon_pr3.py           # every check
    python test_afternoon_pr3.py "page:"   # the checks whose name holds the text

Every check runs on its own temp state/, digests/ and analysis folder; nothing touches the
live state, the pages, DIGEST_BACKUP_DIR, Gemini, Nitter or the network.
"""
import difflib, html as html_mod, io, os, re, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import afternoon_harness as H  # noqa: E402
from afternoon_harness import (d, issue, research, need, pre, arrange, Sandbox, Suite, at,  # noqa: E402
                               same_time, text_of, DAY, DAY_BEFORE, T_FIRST, T_UPDATE, T_NEXT)
from datetime import timedelta  # noqa: E402

S = Suite('Afternoon update, PR 3 (the pages, the switch-over and the desk)')

FORTIWEB, IVANTI, GRAFANA, ISE, NETSCALER, ZYXEL = ('cve-2026-7001', 'cve-2026-7002', 'cve-2026-7008',
                                                    'cve-2026-7005', 'cve-2026-7006', 'cve-2026-7017')
NEW_LINKS = H.AFTERNOON.links() - H.MORNING.links()
ADDED = 'Added 5:02 PM ET'
MARK = re.compile(r'(?:Added \d{1,2}:\d{2} [AP]M ET|Moved from [^<]*?ET|\+\d+ added [^<]*?ET|First edition [^<]*|'
                  r'Drafted [^<]*|Reads [^<]*? update)')
EDITION = re.compile(r'First edition 9:00 AM ET\. Updated 5:02 PM ET: (\d+) items? added, (\d+) new stor(?:y|ies), '
                     r'(\d+) cards? gained items, (\d+) moved\.')
NEXT_MORNING = H.AFTERNOON.plus(rows={'BleepingComputer': [
    ('Jenkins CVE-2026-7030 flaw disclosed', 'https://bc.test/jenkins-next', 'Jenkins disclosed a flaw.', at(13, 0, 19))]})


def day(sb, model=None):
    """The arrange half: the day before and the first edition, with today's code."""
    with arrange():
        return H.morning(sb, model=model if model is not None else H.Model())


def later(sb, model=None, feeds=H.AFTERNOON, when=T_UPDATE, argv=()):
    """The 5:02 PM run, through main() as the scheduled task starts it."""
    return sb.run(list(argv), when=when, feeds=feeds, model=model if model is not None else H.Model())


def updated(sb):
    """The day's issue, which must show the update happened: the first thing every check
    on the update's pages needs, and the reason each fails on today's code."""
    u = sb.issue()
    need([e.get('kind') for e in u.get('editions') or []] == ['first', 'update'],
         'the 5:02 PM run updates the day (editions: first, update)', u.get('editions'))
    return u


def left_out(sb, when=DAY):
    return sb.read('digests', issue.left_out_name(when))


def plain(fragment):
    return html_mod.unescape(re.sub(r'<[^>]+>', '', fragment))


def head_of(card):
    i = card.find('<div class="card-head">')
    return card[i:card.find('</div>', i)] if i >= 0 else ''


def opening_tag_before(html, i):
    return html[html.rfind('<', 0, i):html.find('>', html.rfind('<', 0, i)) + 1]


# ------------------------------------------------------------------- main()

@S.case("main: a later run updates the day's issue", 'A1, J2')
def _():
    with Sandbox() as sb:
        day(sb)
        later(sb)
        updated(sb)
        need(sorted(os.listdir(os.path.dirname(sb.issue_path()))) == ['%s.json' % DAY_BEFORE, '%s.json' % DAY],
             'no second issue')
        pages = sorted(n for n in os.listdir(sb.digests) if n.startswith(DAY))
        need(pages == sorted(['%s.html' % DAY, issue.left_out_name(DAY)]), 'the same address', pages)
        need(NEW_LINKS <= H.seen_urls(sb), 'the new items are marked as seen', sorted(NEW_LINKS - H.seen_urls(sb))[:3])
        need(H.latest_run(sb).get('kind') == 'update', 'and the run is logged as an update', H.latest_run(sb))


@S.case('main: nothing new after an update', 'J3, spec 9.2 item 11')
def _():
    with Sandbox() as sb:
        day(sb)
        later(sb)
        updated(sb)
        before = sb.hashes()
        model = H.Model()
        later(sb, model=model, when=T_UPDATE + timedelta(minutes=10))
        need(sb.hashes() == before and not model.calls, 'a run straight after an update changes no file, writes no '
             'usage line and makes no call', [k for k, _ in model.calls])
        need(any(r.get('kind') == 'nothing new' for r in sb.pending()), "it is logged as 'nothing new'", sb.pending())


@S.case('main: the next morning', 'I4, spec 9.2 item 12')
def _():
    with Sandbox() as sb:
        day(sb)
        later(sb)
        updated(sb)
        sb.run(when=T_NEXT, feeds=NEXT_MORNING, model=H.Model())
        nxt = sb.issue('2026-11-19')
        have = {k[1] for k in H.places(nxt)}
        need('https://bc.test/jenkins-next' in have, "the next day's first run makes its issue")
        again = {x for x in have if d.normalize_url(x) in NEW_LINKS}
        need(not again, 'and repeats no item the update added', sorted(again)[:4])


@S.case('main: --all on a day with an issue', 'J5')
def _():
    with Sandbox() as sb:
        day(sb)
        with arrange():
            before = sb.hashes(protected_only=True)
        later(sb, argv=['--all'])
        need(sb.hashes(protected_only=True) == before, '--all on a day with an issue is turned away and writes nothing')
        need([r for r in sb.pending() if r.get('kind') == 'turned away' and '--all' in text_of(r)],
             "and it is logged: '--all would add the morning's items again'", sb.pending())


@S.case('main: an issue with no inputs', 'J8')
def _():
    with Sandbox() as sb:
        day(sb)
        with arrange():
            iss = sb.issue()
            iss.pop('inputs')
            d.write_issue(iss, sb.stories())                 # an issue saved before 2026-11-02 had none
            with open(sb.issue_path(), 'rb') as f:
                saved = f.read()
        later(sb)
        with open(sb.issue_path(), 'rb') as f:
            need(f.read() == saved, 'an issue saved without inputs is left as it is')
        need(not NEW_LINKS & H.seen_urls(sb), 'its items wait')
        need([r for r in sb.pending() if r.get('kind') == 'turned away' and 'without inputs' in text_of(r)],
             "and the run is logged: 'issue saved without inputs'", sb.pending())


@S.case('main: --no-save on a day with an issue', 'J6')
def _():
    with Sandbox() as sb:
        day(sb)
        with arrange():
            before = sb.hashes()
        later(sb, argv=['--no-save'])
        preview = sb.read('digests', 'preview.html') if os.path.exists(sb.path('digests', 'preview.html')) else ''
        need(ADDED in preview and 'Updated 5:02 PM ET' in preview, 'the preview shows the update, marks included')
        after = {k: v for k, v in sb.hashes().items() if k != 'digests/preview.html'}
        need(after == before and not os.path.exists(sb.lock_path()), 'and nothing is saved')


@S.case('main: newest activity first', 'A7')
def _():
    with Sandbox() as sb:
        day(sb)
        later(sb)
        u = updated(sb)
        with arrange():
            # today's sort rule over the same day of items, rebuilt with today's build
            ref, _, _ = d.build_issue(u['inputs'], H.KEYS, H.PROFILE, d.last_issue_before(DAY), models=False)
        for ln, rl in zip(u['lanes'], ref['lanes']):
            got = [c['id'] for c in ln['cards'] if not c['id'].startswith('ai-')]
            want = [c['id'] for c in rl['cards'] if not c['id'].startswith('ai-')]
            need(got == want, 'update items sort in with the rest, by the one rule: %s' % ln['name'], (got, want))


@S.case('main: the update reads the X feeds', 'E3, Q10')
def _():
    with Sandbox() as sb:
        day(sb)
        pre('nitter.one.test' in sb.page(), "the morning's Sources panel names its Nitter instance (today's code)")
        del sb.x_reads[:]
        later(sb)
        updated(sb)
        need({h for h, w in sb.x_reads if w == T_UPDATE} == {f['handle'] for f in H.X_FEEDS},
             'the update reads every X feed through Nitter, as the morning does', sb.x_reads)
        need('nitter.five.test' in sb.page(), "and the Sources panel names the update's instances")


@S.case('main: the 9 AM page', 'section 2')
def _():
    with Sandbox() as sb:
        with arrange():
            with io.open(os.path.join(H.FIXTURES, 'daily.html'), encoding='utf-8', newline='') as f:
                base = f.read()
        H.first_run(sb)
        page = sb.page()
        need('First edition 9:00 AM ET' in page, "the first run's page says 'First edition 9:00 AM ET' under the date")

        def norm(h, edition):
            h = H.strip_style(h)
            h = re.sub(r'<footer>.*?</footer>', '<footer></footer>', h, flags=re.S)
            # the Sources panel's no-break spaces and no-wrap spans (export UI review,
            # 2026-12-01) are not in the baseline, which stays as it is; folded in that
            # panel only, so a change elsewhere still shows; so is a long row's class (the
            # social feeds UI review's recheck, 2026-12-02)
            h = re.sub(r'<h2 class="display">Sources</h2>.*?</section>', lambda m: re.sub(
                r'<span class="nw">([^<]*)</span>', r'\1', m.group(0)).replace('&nbsp;', ' ').replace(
                '<li class="long">', '<li>'), h, flags=re.S)
            if not edition:
                # names P2 (2026-11-25): the KEV story for CVE-2026-109618 reads PHP2Shell,
                # the listed name for that id (the rules page's bind and title rule). The
                # baseline is the page from before the afternoon build and stays as it is.
                # Only the Investigate row: the KEV panel still names the product, PHP.
                h = re.sub(r'<strong>PHP</strong>(\s*<ul class="inv-why">)', r'<strong>PHP2Shell</strong>\1', h)
            if edition:
                i = h.find('First edition 9:00 AM ET')
                start = h.rfind('<', 0, i)
                tag = re.match(r'<(\w+)', h[start:]).group(1)
                h = h[:start] + h[h.find('</%s>' % tag, i) + len(tag) + 3:]
            return re.sub(r'>\s+<', '><', h)
        a, b = norm(base, False), norm(page, True)
        if a != b:
            diff = [x for x in difflib.unified_diff(a.split('<'), b.split('<'), lineterm='', n=0)
                    if x[:1] in '+-' and x[:3] not in ('+++', '---')]
            need(False, "and differs from today's page (fixtures/first-run/daily.html) only by that line and the "
                 "footer, the stylesheet aside", diff[:6])


# ------------------------------------------------------------------- the marks

@S.case('page: Added marks', 'A2, D1, D2, E2')
def _():
    with Sandbox() as sb:
        day(sb)
        later(sb)
        updated(sb)
        p, lo = sb.page(), left_out(sb)
        kev = H.section_html(p, '<h2 class="display">Added to CISA KEV</h2>')
        inv = H.section_html(p, 'class="panel inv-panel')
        for where, frag in (('a headline added to a card', H.element_with(p, 'https://reg.test/fortiweb-admins')),
                            ('a single-item row', H.element_with(p, 'https://bc.test/langflow-exploit')),
                            ('a post', H.element_with(p, 'https://bsky.test/beaumont-grafana')),
                            ('a KEV entry', H.element_with(kev, 'CVE-2026-7001', having='kev-row')),
                            ('a Left out row', H.element_with(lo, 'Phishing kit targets payroll staff'))):
            need(ADDED in frag, "%s reads 'Added 5:02 PM ET'" % where, frag[:200])
        # an Investigate row new to the panel says so in its own words, since 'Added' on the
        # page means fetched at the update (UI review of PR 3, the analyst's call 2026-11-23)
        citrix = H.element_with(inv, 'Citrix NetScaler')
        need('In this panel since 5:02 PM ET' in citrix and ADDED not in citrix,
             "an Investigate row new at the update reads 'In this panel since 5:02 PM ET'", citrix[:200])
        need(ADDED not in H.element_with(p, 'https://bc.test/fortiweb-patch'), 'a morning headline carries no mark')
        for html in (p, lo):
            for mm in re.finditer(re.escape(ADDED), html):
                tag = opening_tag_before(html, mm.start())
                need('added' in tag and 'style=' not in tag and 'lane' not in tag,
                     'each mark is the words in an outlined label, with no lane color', tag)


@S.case('page: a story first seen in the update', 'A3')
def _():
    with Sandbox() as sb:
        day(sb)
        later(sb)
        updated(sb)
        p = sb.page()
        h = head_of(H.card_html(p, ISE))
        need('New story' in h and ADDED in h, "the Cisco ISE card shows New story and 'Added 5:02 PM ET'", h[:300])
        r = H.element_with(p, 'https://bc.test/langflow-exploit')
        need('New story' in r and ADDED in r, "the Langflow row does too", r[:300])


@S.case('page: a card that gained items', 'A4, Q5')
def _():
    with Sandbox() as sb:
        m = day(sb)
        later(sb)
        u = updated(sb)
        card = H.holder_of_story(u, FORTIWEB) or {}
        n = len([r for r in card.get('items', []) + (card.get('social') or []) if same_time(r.get('added_at'), T_UPDATE)])
        need(n, 'the FortiWeb card gained items at 5:02 PM')
        h = head_of(H.card_html(sb.page(), FORTIWEB))
        need('+%d added 5:02 PM ET' % n in h, "its head says '+%d added 5:02 PM ET'" % n, h[:300])
        was = H.holder_of_story(m, FORTIWEB)['status']
        need(('New story' in h) == (was == 'new') and card.get('status') == was,
             'and its New story or Updated tag is unchanged', (was, card.get('status')))


@S.case('page: Moved marks', 'B3, B4, E1')
def _():
    with Sandbox() as sb:
        day(sb)
        later(sb)
        updated(sb)
        p = sb.page()
        for where, frag, want in (
                ('the MFA headline that left the SonicOS card', H.element_with(p, 'https://bc.test/sonicwall-mfa'),
                 'Moved from the SonicWall SonicOS card at 5:02 PM ET'),
                ('the Ivanti card that moved up a lane', head_of(H.card_html(p, IVANTI)),
                 'Moved from New flaws at 5:02 PM ET'),
                ("the Grafana row a post moved", H.element_with(p, 'Grafana CVE-2026-7008 flaw patched'),
                 'Moved from New flaws at 5:02 PM ET'),
                ('the Delta crew headline a rule took', H.element_with(p, 'https://csd.test/delta-zyxel'),
                 'Moved from the Delta crew card at 5:02 PM ET')):
            need(want in frag, "%s says '%s'" % (where, want), plain(frag)[:200])


@S.case('page: the line under the date and the footer', 'A5, A6')
def _():
    with Sandbox() as sb:
        day(sb)
        later(sb)
        u = updated(sb)
        ed = u['editions'][-1]
        # the cards count is the cards whose head shows '+N added' (the analyst's call,
        # 2026-11-23, after the UI review): the reader can check it against the page
        gained = len(re.findall(r'class="mark added">\+\d+ added 5:02 PM ET<', sb.page()))
        want = [ed.get('added'), ed.get('new_stories'), gained, ed.get('moved')]
        need(gained > 0, 'the test day has cards that gained items')
        for name, html in (('daily', sb.page()), ('Left out', left_out(sb))):
            mm = EDITION.search(plain(html))
            need(mm and [int(x) for x in mm.groups()] == want, 'the %s page gives both times in ET and the counts '
                 'under the date' % name, mm and mm.group(0))
        f = plain(H.footer_html(sb.page()))
        need('First edition 9:00 AM ET. Updated 5:02 PM ET.' in f and 'Generated' not in f,
             'the footer gives both times in ET', f[-200:])


@S.case('page: a first run at 5:02 PM', 'A8')
def _():
    with Sandbox() as sb:
        sb.run(when=T_UPDATE, feeds=H.FIRST_RUN)
        p = sb.page()
        need('First edition 5:02 PM ET' in p, "it reads 'First edition 5:02 PM ET'")
        need(not re.search(r'Added \d{1,2}:\d{2} [AP]M ET', p) and 'Updated 5:02' not in p, 'and carries no Added mark')


@S.case('page: marks survive a re-render and a replay', 'A9')
def _():
    with Sandbox() as sb:
        day(sb)
        later(sb)
        updated(sb)
        marks = MARK.findall(sb.page())
        need(ADDED in marks, 'the updated page carries its marks')
        sb.run(['--rerender'], when=T_NEXT + timedelta(hours=5))
        need(MARK.findall(sb.page()) == marks, '--rerender with the clock moved gives the same marks and lines',
             sorted(set(MARK.findall(sb.page())) ^ set(marks))[:4])
        sb.run(['--replay', DAY, '--no-summary'], when=T_NEXT + timedelta(hours=6))
        need(MARK.findall(sb.page()) == marks, 'and so does a replay', sorted(set(MARK.findall(sb.page())) ^ set(marks))[:4])


@S.case('page: summary labels', 'C1, Q7')
def _():
    with Sandbox() as sb:
        day(sb)
        later(sb, model=H.Model(fail={'summary': lambda p: H.draft_error() if 'FortiWeb' in p else None}))
        u = updated(sb)
        p = sb.page()
        need('Drafted 5:02 PM ET.' in plain(H.card_html(p, ISE)), "a summary drafted at the update says 'Drafted 5:02 PM "
             "ET.'")
        n = (((H.holder_of_story(u, FORTIWEB) or {}).get('summary') or {}).get('before') or {}).get('added')
        need(n, "the FortiWeb card keeps its morning summary after a failed redraft")
        want = 'Drafted 9:00 AM ET, before the %d items added at 5:02 PM ET.' % n
        need(want in plain(H.card_html(p, FORTIWEB)), "and says '%s'" % want)


@S.case('page: a failed 5 PM marker', 'D4')
def _():
    with Sandbox() as sb:
        day(sb)
        sb.patch(d, 'mark_priority', H.raiser(H.Forced('marker down')))
        later(sb)
        updated(sb)
        inv = H.section_html(sb.page(), 'class="panel inv-panel')
        need('inv-failed' in inv, 'the panel keeps its dashed border')
        need('The 5:02 PM ET check failed; these are the rows from 9:00 AM ET.' in plain(inv),
             'which names the time of the failed check', plain(inv)[:300])
        need('PHP' in plain(inv) and 'SonicWall SonicOS' in plain(inv), "and shows the morning's rows")


@S.case('page: a kept Investigate row', 'D3')
def _():
    with Sandbox() as sb:
        day(sb)
        later(sb)
        u = updated(sb)
        kept = {r['title']: r for r in (u.get('priority') or {}).get('kept') or []}
        # titled PHP2Shell since names P2: the listed name for CVE-2026-109618
        need(H.PHP_TITLE in kept, 'PHP is kept in the panel after the update')
        li = plain(H.element_with(H.section_html(sb.page(), 'class="panel inv-panel'), H.PHP_TITLE))
        need('Reads Watch for change after the 5:02 PM ET update' in li, 'it says what it reads after the update', li)
        need(all(issue.merge_reasons([x])[0] in li for x in kept[H.PHP_TITLE].get('reasons') or [])
             and kept[H.PHP_TITLE].get('reasons'), 'with its reasons', li)


@S.case('page: the Left out page', 'E2')
def _():
    with Sandbox() as sb:
        day(sb)
        later(sb)
        u = updated(sb)
        lo = left_out(sb)
        need('Ransom gang leaks hotel guest data' in lo and ADDED in H.element_with(lo, 'Phishing kit targets payroll'),
             "it covers the whole day: the morning's rows and the update's, marked")
        # code review of PR 3, F4: the in-scope list's copies of lane rows carry their marks too
        widget = re.search(r'Widget store breach exploited in campaign</a>(.*?)</li>', lo, re.S)
        need(widget and ADDED in widget.group(1),
             "an item the update added in 'In scope, not linked to a story' carries its Added mark")
        runs = (u.get('lane_check') or {}).get('by_run') or []
        need(len(runs) == 2, 'the second read records each run')
        want = '%d items read at 9:00 AM ET, %d at 5:02 PM ET' % (runs[0]['read'], runs[1]['read'])
        need(want in plain(lo), "its second read line gives each run's count: '%s'" % want)


@S.case('page: the weekly page', 'F1, F2')
def _():
    with Sandbox() as sb:
        day(sb)
        later(sb)
        u = updated(sb)
        w = sb.read('digests', 'weekly.html')
        n = re.findall(r'href="%s\.html#%s"[^>]*>(\d+)<' % (DAY, FORTIWEB), w)
        need(n == [str(len(H.holder_of_story(u, FORTIWEB)['items']))], "today's square counts the whole day",
             (n, len(H.holder_of_story(u, FORTIWEB)['items'])))
        need(re.search(r'href="%s\.html#%s"' % (DAY, ISE), w), 'including a story first seen in the update')
        need(not re.search(r'Added \d{1,2}:\d{2} [AP]M ET|Moved from', w), 'and no Added or Moved mark appears')


@S.case('page: report links', 'F6')
def _():
    with Sandbox() as sb:
        H.publish_ise_report(sb)
        day(sb)
        pre('No Bugatu story has carried CVE-2026-7005 yet.' in sb.read('digests', 'reports', 'CVE-2026-7005.html'),
            "the published Cisco ISE report has no story at 9 AM (today's code)")
        later(sb)
        updated(sb)
        rp = sb.read('digests', 'reports', 'CVE-2026-7005.html')
        need('href="../%s.html#%s"' % (DAY, ISE) in rp and '<article class="card" id="%s">' % ISE in sb.page(),
             "the report's On Bugatu link points at the updated card")


@S.case('replay: the footer of a two-run day', 'G5, G4')
def _():
    with Sandbox() as sb:
        day(sb)
        later(sb)
        updated(sb)
        sb.run(['--replay', DAY_BEFORE, '--no-summary'], when=T_UPDATE + timedelta(hours=1))
        two = plain(H.footer_html(sb.page()))
        need('from the issue as last published at 5:02 PM ET' in two, "a two-run day's replay line says 'from the "
             "issue as last published at 5:02 PM ET'", two[-300:])
        one = plain(H.footer_html(sb.page(DAY_BEFORE)))
        need("from the morning's issue" in one, "a one-run day keeps today's wording", one[-300:])


# ------------------------------------------------------------------- the desk and the layer

def with_layer(sb):
    with arrange():
        aa = H.make_analysis(sb.root)
        os.environ[research.ENV] = aa
    return aa


@S.case('desk: after an update', 'F4')
def _():
    with Sandbox() as sb:
        aa = with_layer(sb)
        day(sb)
        desk = os.path.join(aa, 'desk', 'index.html')
        pre('https://csd.test/netscaler-patch' in io.open(desk, encoding='utf-8').read(),
            "the morning desk lists NetScaler's research behind the coverage (today's code)")
        later(sb)
        u = updated(sb)
        text = io.open(desk, encoding='utf-8').read()
        n = (u.get('priority') or {}).get('counts', {}).get('Investigate today')
        need('Version 1: %d investigate today' % n in text, 'the desk shows the updated marker',
             re.findall(r'Version 1: \d+ investigate today', text))
        need('https://sw.test/netscaler-exploited' in text, "Behind the coverage (in Research on file) lists the update's items")


@S.case('desk: the week keeps the desk link', 'F5, spec 9.2 item 9')
def _():
    with Sandbox() as sb:
        with_layer(sb)
        day(sb)
        later(sb)
        updated(sb)
        for when in (DAY_BEFORE, DAY):
            need('class="desk-link"' in sb.page(when), 'the %s page keeps the desk link' % when)
        need('rep-id' in H.card_html(sb.page(), NETSCALER), 'and the unpublished report chip, on the NetScaler card '
             'the update made')


@S.case('layer: public pages after an update', 'F7')
def _():
    with Sandbox() as sb:
        day(sb)
        later(sb)
        updated(sb)
        for when in (DAY_BEFORE, DAY):
            p = sb.page(when)
            need(not [x for x in ('desk-link', 'LOCAL ONLY', '--desk-band', 'rep-box') if x in p],
                 'with the layer off, the updated %s page carries nothing private' % when)


if __name__ == '__main__':
    sys.exit(S.run(sys.argv[1] if len(sys.argv) > 1 else None))
