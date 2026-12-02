# -*- coding: utf-8 -*-
"""Offline checks for the private research layer (research.py, desk.py and their hooks in
digest.py and issue.py).

Every check builds its own analysis folder, stories and issues in a temp directory: the
analyst's real research folder and the digest's real state are never read. The cases are
the ones the layer exists for: research captured before a story took new items, a page the research cites coming up again, research with no report yet,
a report older than its research (on the desk), story cards on the daily and weekly pages
carrying only the report link and Exploitation Status from the layer, the Recent reports
panel above the KEV panel, each published report's own Bugatu page, and the layer switching
itself off.

    python test_research.py
"""
import hashlib, io, json, os, shutil, sys, tempfile
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import digest as d  # noqa: E402
import desk  # noqa: E402
import issue  # noqa: E402
import published  # noqa: E402
import reportpages  # noqa: E402
import research  # noqa: E402

os.environ.pop(d.BACKUP_ENV, None)
os.environ.pop(research.ENV, None)
# never the real cve-reports clone: in the main checkout it sits beside the skills repo,
# and write_pages would put the analyst's published reports on the pages under test
os.environ[published.ENV] = os.path.join(HERE, 'no-such-cve-reports-clone')

with io.open(os.path.join(HERE, 'keys.json'), encoding='utf-8') as f:
    KEYS = json.load(f)

failures = []


def check(name, ok, detail=''):
    print(('PASS  ' if ok else 'FAIL  ') + name + ('  [%s]' % (detail,) if detail and not ok else ''))
    if not ok:
        failures.append(name)


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with io.open(path, 'w', encoding='utf-8', newline='') as f:
        f.write(text)


CITED = 'https://unit42.example.test/threat-brief-acme'


def research_md(date_line, extra=''):
    return ('# Research: CVE-2026-1001\n\nSource 1: %s\n%s\n\n**Analysis date:** %s  \n' % (CITED, extra, date_line))


KEY_FACTS = ('| | |\n|---|---|\n| Affected | Acme Gateway before 4.2 |\n'
             '| CVSS | 9.8 Critical, `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (Acme) |\n'
             '| Minimum safe build | Acme Gateway 4.2 |\n\n')


def report_md(status, rdate, captured, link='https://vendor.example.test/advisory', facts=None, zero='No'):
    """facts: None for no key-facts table, 'foot' for a Key Facts section above Sources
    (the reports since 2026-11-01), 'head' for the table under the bottom line with no
    heading (the older published reports). zero: the Zero-Day bullet's answer (since
    2026-11-12), or None for no bullet."""
    return ('# CVE-2026-1001: Acme Gateway flaw\n\n**Exploitation Status:** %s\n%s\n> The bottom line, with `code` in it.\n\n'
            '%s## Root Cause\n\nA flaw in [the `parse()` helper](%s) and [a bad link](javascript:alert(1)).\n\n'
            '## In the Wild Reports\n\n### Exploitation reported on real systems\n\nA victim.\n\n'
            '### Attempts not shown to succeed\n\nA probe with `code`.\n\n'
            '## Timeline of Events\n\n| Date | Event |\n|---|---|\n| 2026-10-01 | Disclosed |\n| 2026-10-02 | Patched |\n\n'
            '%s## Sources\n\n- [Vendor](%s)\n- [Other](https://other.example.test/)\n\n<!-- About this report\n'
            '**Report date:** %s\n**Skill version:** cve-assisted-reports 2026-11-10.5\n'
            '**Research:** CVE-2026-1001_Acme-Gateway_assisted-research.md, sources captured %s\n-->\n'
            % (status, '- **Zero-Day:** %s\n' % zero if zero else '', KEY_FACTS if facts == 'head' else '', link,
               '## Key Facts\n\n' + KEY_FACTS if facts == 'foot' else '', link, rdate, captured))


def make_analysis(root):
    """Three CVEs: CVE-2026-1001 with a v1 and a v2 file, a sidecar and a published report;
    CVE-2026-1002 with research only, its date in long form; CVE-2026-1003 with a report
    older than its research."""
    aa = os.path.join(root, 'research-outputs')
    rdir = os.path.join(aa, research.RESEARCH_DIR)
    write(os.path.join(rdir, 'CVE-2026-1001_Acme-Gateway_assisted-research.md'), research_md('2026-09-01'))
    write(os.path.join(rdir, 'CVE-2026-1001_Acme-Gateway_assisted-research_v2.md'),
          research_md('2026-10-20; updated 2026-10-25'))
    write(os.path.join(rdir, 'CVE-2026-1001_Acme-Gateway_assisted-research_v2.sidecar.json'), json.dumps({
        'exploitation': {'aggregate': 'Suspected'},
        'sources': [{'urls': [CITED], 'dates': {'Captured': {'iso': '2026-10-27'}}},
                    {'urls': ['https://vendor.example.test/advisory'], 'dates': {'Captured': {'iso': '2026-10-21'}}}]}))
    write(os.path.join(rdir, 'CVE-2026-1002_Zeta-Server_assisted-research.md'),
          '# R\n\n**Research date:** October 29, 2026\n')
    write(os.path.join(rdir, 'CVE-2026-1003_Old-Box_assisted-research.md'), research_md('2026-10-30'))
    write(os.path.join(rdir, 'CVE-2026-1004_Noted-App_assisted-research.md'),
          research_md('2026-09-26 (hand-corrected 2026-10-05: a label renamed)'))
    # a sidecar of the wrong shape costs its own CVE, never the others
    write(os.path.join(rdir, 'CVE-2026-1005_Broken-Side_assisted-research.md'), research_md('2026-10-01'))
    write(os.path.join(rdir, 'CVE-2026-1005_Broken-Side_assisted-research.sidecar.json'),
          json.dumps({'exploitation': {'aggregate': 'No Known'}, 'sources': ['not a record']}))
    write(os.path.join(rdir, 'CVE-2026-1006_Odd-Date_assisted-research.md'), research_md('2026-10-02'))
    write(os.path.join(rdir, 'CVE-2026-1006_Odd-Date_assisted-research.sidecar.json'),
          json.dumps({'sources': [{'dates': {'Captured': {'iso': 'unknown'}}}]}))
    write(os.path.join(rdir, '_archive', 'CVE-2026-9999_Gone_assisted-research.md'), research_md('2026-01-01'))
    rep = os.path.join(aa, research.REPORTS_DIR)
    write(os.path.join(rep, 'CVE-2026-1001_Acme-Gateway_assisted-report.md'),
          report_md('**Suspected**', '2026-10-28', '2026-10-21 and 2026-10-27'))
    write(os.path.join(rep, 'CVE-2026-1003_Old-Box_assisted-report.md'),
          report_md('Confirmed', 'September 30, 2026', '2026-09-29', facts='foot'))
    write(os.path.join(root, 'cve-reports', 'reports', 'CVE-2026-1001_Acme-Gateway_assisted-report.md'), 'published')
    return aa


def row(source, title, link, date='Oct 29'):
    return {'source': source, 'date': date, 'title': title, 'link': link, 'notes': [], 'meta': ''}


def card(sid, title, ids, items, social=()):
    return {'id': sid, 'title': title, 'status': 'updated', 'kev': '', 'ids': ids, 'counts': '%d items' % len(items),
            'since': '', 'aliases': [], 'summary': None, 'evidence': [], 'learned': [], 'items': items,
            'social': list(social)}


NEWS = 'https://news.example.test/Acme-Attacks?id=AB12'
OLD_NEWS = 'https://news.example.test/acme-disclosed'
STORIES = {
    'cve-2026-1001': {'title': 'Acme Gateway', 'keys': ['CVE-2026-1001', 'AcmeShell'], 'first_seen': '2026-10-20',
                      'terms': ['Acme'],
                      'kev': [{'cve': 'CVE-2026-1001', 'date_added': '2026-10-29', 'vendor': 'Acme', 'product': 'Gateway'}],
                      'seen': {OLD_NEWS: '2026-10-21', CITED: '2026-10-29', NEWS.lower(): '2026-10-30'}},
    'cve-2026-1002': {'title': 'Zeta Server', 'keys': ['CVE-2026-1002'], 'first_seen': '2026-10-28',
                      'seen': {'https://news.example.test/zeta': '2026-10-28'}},
    'cve-2026-2002': {'title': 'Acme Gateway SSO', 'keys': ['CVE-2026-2002'], 'first_seen': '2026-10-30',
                      'terms': ['Acme Gateway'], 'seen': {'https://news.example.test/sso': '2026-10-30'}},
}
POST = {'source': 'Some Analyst, Bluesky', 'date': 'Oct 30', 'published': '2026-10-30T10:00:00+00:00',
        'link': 'https://bsky.example.test/post/1', 'text': 'Seeing AcmeShell attempts.'}


def issue_for(day, triage):
    data = d.issue_data([], [], [], [], {}, None, {}, datetime(2026, 10, 31, 12, tzinfo=timezone.utc), 7, 1, KEYS)
    data['date'] = day
    lane = next(ln for ln in data['lanes'] if ln['key'] == 'exploited')
    lane['cards'] = [card('cve-2026-1001', 'Acme Gateway', ['CVE-2026-1001'],
                          [row('Unit 42', 'Threat Brief: Acme (Updated October 29)', CITED),
                           row('The Example News', 'Attackers hit Acme gateways', NEWS, 'Oct 30'),
                           row('The Example News', 'Acme discloses a flaw', OLD_NEWS, 'Oct 21')], [POST]),
                     card('cve-2026-1002', 'Zeta Server', ['CVE-2026-1002'],
                          [row('The Example News', 'Zeta flaw', 'https://news.example.test/zeta', 'Oct 28')])]
    new = next(ln for ln in data['lanes'] if ln['key'] == 'new')
    new['cards'] = [card('cve-2026-2002', 'Acme Gateway SSO', ['CVE-2026-2002'],
                         [row('The Example News', 'Acme SSO bug', 'https://news.example.test/sso', 'Oct 30')])]
    data['triage'] = triage
    return data


KINDS = {'Unit 42': 'research', 'The Example News': 'news', 'Some Analyst, Bluesky': 'social'}

# --- switching on and off -----------------------------------------------------------

tmp = tempfile.mkdtemp(prefix='research-test-')
try:
    aa = make_analysis(tmp)
    check('off: no variable means no layer', research.analysis_dir({}) is None)
    check('off: an empty variable means no layer', research.analysis_dir({research.ENV: '  '}) is None)
    check('off: a folder without cve-assisted-research means no layer',
          research.analysis_dir({research.ENV: tmp}) is None)
    check('on: the analysis folder', research.analysis_dir({research.ENV: aa}) == os.path.abspath(aa))

    # --- reading the research --------------------------------------------------------
    rs = research.scan(aa)
    a = rs['CVE-2026-1001']
    check('scan: the highest _vN file is the one read', a['file'].endswith('_v2.md'), a['file'])
    check('scan: an _archive folder is skipped', 'CVE-2026-9999' not in rs)
    check('scan: the capture is the newest of the sidecar captures and the date line', a['captured'] == '2026-10-27',
          a['captured'])
    check('scan: the sidecar grade and source count', a['grade'] == 'Suspected' and a['sources'] == 2)
    check('scan: a long-form research date is read', rs['CVE-2026-1002']['captured'] == '2026-10-29',
          rs['CVE-2026-1002']['captured'])
    check('scan: the report status loses its bold marks, and the Zero-Day bullet is read beside it (2026-11-12)',
          a['report']['status'] == 'Suspected' and a['report']['zero_day'] == 'No'
          and research.zero_day_of(a) == 'No' and research.zero_day_of(rs['CVE-2026-1002']) == '', a['report'])
    nested = ('## Executive Summary\n\n- **What it is:** A flaw.\n- **Exploitation Status:** Confirmed\n'
              '  - **Zero-Day:** Yes, exploited before its fix on Sept. 15, 2026\n  - Seen on real targets.\n')
    zm = research.ZERO_DAY_BULLET.search(nested)
    sm = research.RATING_BULLET.search(nested)
    check('scan: the Zero-Day answer nested under the rating line is read (report skill 2026-11-19.2)',
          zm is not None and zm.group(1).strip() == 'Yes, exploited before its fix on Sept. 15, 2026'
          and sm is not None and sm.group(1).strip() == 'Confirmed', (zm and zm.group(1), sm and sm.group(1)))
    check('scan: report dates in both forms', a['report']['date'] == '2026-10-28'
          and rs['CVE-2026-1003']['report']['date'] == '2026-09-30')
    check('scan: published when the cve-reports copy exists, not published when it does not',
          a['report']['published'] is True and rs['CVE-2026-1003']['report']['published'] is False)
    check('scan: research with no report has none', rs['CVE-2026-1002']['report'] is None)
    check('scan: a date in a parenthetical note on the date line is not a capture',
          rs['CVE-2026-1004']['captured'] == '2026-09-26', rs['CVE-2026-1004']['captured'])
    check('scan: a sidecar of the wrong shape drops its CVE only, and says so',
          'CVE-2026-1005' not in rs and 'CVE-2026-1001' in rs
          and any('CVE-2026-1005' in m for m in (lambda l: (research.scan(aa, l.append), l)[1])([])))
    check('scan: a capture date that is not a date is ignored',
          rs['CVE-2026-1006']['captured'] == '2026-10-02', rs['CVE-2026-1006']['captured'])

    # --- the joins and the queue ---------------------------------------------------------
    issues = {'2026-10-31': issue_for('2026-10-31', ['CVE-2026-2002', 'CVE-2026-1001'])}
    layer = research.Layer(aa, STORIES, issues, KINDS, os.path.join(tmp, 'digests'))
    since = layer.since('cve-2026-1001', a['captured'], a['urls'])
    check('since: only items dated after the capture day, newest first, with the feed\'s own link, not the '
          'lower-cased key', [i['link'] for i in since] == [NEWS, CITED], since)
    check('since: a URL the research holds is marked cited, with its feed kind',
          since[1]['cited'] and since[1]['kind'] == 'research' and not since[0]['cited'])
    # 2026-11-02 code review: a Metasploit Wrap Up opens no story, but a saved story
    # holding one of its CVEs records its link, and the desk reads it from the wrap-up's
    # Research row
    WRAP = 'https://www.rapid7.example.test/blog/post/Metasploit-Wrap-Up-Acme'
    wrap_it = {'source_id': 'rapid7', 'source': 'Rapid7', 'categories': [], 'link': WRAP,
               'title': 'Metasploit Wrap-Up: Acme Gateway and More', 'summary': 'A module for CVE-2026-1001.',
               'published': datetime(2026, 10, 30, 15, tzinfo=timezone.utc), 'why': d.MODULE_ROLLUP}
    wrap_issue = d.issue_data([], [], [wrap_it], [], {}, None, {}, datetime(2026, 10, 30, 16, tzinfo=timezone.utc),
                              7, 1, KEYS)
    wrap_issue['date'] = '2026-10-30'
    wrap_prior = {sid: dict(rec, last_seen='2026-10-30T12:00:00+00:00') for sid, rec in STORIES.items()}
    wrap_saved = d.story_state([], wrap_prior, datetime(2026, 10, 30, 16, tzinfo=timezone.utc), KEYS, (), [wrap_it])
    wrap_layer = research.Layer(aa, wrap_saved, dict(issues, **{'2026-10-30': wrap_issue}),
                                dict(KINDS, Rapid7='research'), os.path.join(tmp, 'digests'))
    wrap_since = [i for i in wrap_layer.since('cve-2026-1001', a['captured'], a['urls']) if i['source'] == 'Rapid7']
    check('since: a wrap-up naming a researched CVE is listed, with its row\'s title and the feed\'s own link',
          len(wrap_since) == 1 and wrap_since[0]['link'] == WRAP and wrap_since[0]['day'] == '2026-10-30'
          and wrap_since[0]['title'] == wrap_it['title'] and wrap_since[0]['kind'] == 'research', wrap_since)
    q = layer.queue()
    check('queue: one entry, for the story behind its research', [e['story'] for e in q] == ['cve-2026-1001'], q)
    reasons = ' '.join(q[0]['reasons'])
    check('queue: the reasons name the items, the cited page, the KEV entry since and the posts',
          '2 items dated after' in reasons and 'already cites' in reasons and 'Unit 42' in reasons
          and 'CISA added CVE-2026-1001 to KEV on Oct 29' in reasons and '1 social post' in reasons, reasons)
    quiet = dict(STORIES, **{'cve-2026-1001': dict(STORIES['cve-2026-1001'], seen={OLD_NEWS: '2026-10-21',
                                                                                   CITED: '2026-10-27'})})
    check('queue: a story quiet since the capture leaves the queue on its own',
          research.Layer(aa, quiet, issues, KINDS, tmp).queue() == [])
    req = layer.update_request('CVE-2026-1001')
    check('request: names the product and the capture, and says no lead is a source',
          req.startswith('Update the research on Acme Gateway CVE-2026-1001') and 'None is a source' in req, req)
    check('request: research-team page, news lead and unverified post, each labeled',
          '- Research-team page the research already cites, may be revised: %s' % CITED in req
          and '- News, trace to the party that did the work (The Example News, Oct 30): %s' % NEWS in req
          and '- Social post, unverified (Some Analyst, Bluesky, Oct 30)' in req and OLD_NEWS not in req, req)
    cands = layer.candidates()
    check('candidates: the triage list without CVEs that have research, with a same-product pointer',
          [g['cves'] for g in cands] == [['CVE-2026-2002']] and cands[0]['same'] == ['CVE-2026-1001'], cands)
    check('desk count: queued CVEs plus candidates', layer.desk_count() == 2, layer.desk_count())
    check('candidates: the story headlines ride along, newest first',
          [h['title'] for h in cands[0]['heads']] == ['Acme SSO bug'] and cands[0]['heads'][0]['kind'] == 'news',
          cands[0]['heads'])
    named = desk.desk_page(layer).split('id="desk-candidates"')[1].split('id="desk-onfile"')[0]
    check('desk: a named candidate keeps its title, folds its headlines and gets no headline line',
          'data-text="CVE-2026-2002 (Acme Gateway SSO)"' in named and 'Headlines: 1 item' in named
          and 'class="dsub"' not in named, named)
    # 2026-11-04: a story with no product name is titled with its bare CVE id, and the desk
    # showed nothing else; its newest headline now says what it is
    BARE = 'https://news.example.test/siemens'
    bare_issue = issue_for('2026-10-31', ['CVE-2026-3003'])
    next(ln for ln in bare_issue['lanes'] if ln['key'] == 'new')['compact'] = [
        dict(row('The Example News', 'Attackers exploit a Siemens IoT2050 flaw', BARE, 'Oct 31'), story='cve-2026-3003')]
    bare_stories = dict(STORIES, **{'cve-2026-3003': {'title': 'CVE-2026-3003', 'keys': ['CVE-2026-3003'],
                                                      'first_seen': '2026-10-31', 'seen': {BARE: '2026-10-31'}}})
    bare = desk.desk_page(research.Layer(aa, bare_stories, {'2026-10-31': bare_issue}, KINDS, os.path.join(tmp, 'digests')))
    bare = bare.split('id="desk-candidates"')[1].split('id="desk-onfile"')[0]
    check('desk: a candidate titled only with its CVE id shows its newest headline, linked, and the triage '
          'request names it', '<p class="dsub"><a href="%s"' % BARE in bare
          and 'data-text="CVE-2026-3003 (Attackers exploit a Siemens IoT2050 flaw)"' in bare, bare)

    two = dict(STORIES, **{'acmeshell-wave': {'title': 'AcmeShell wave', 'keys': ['CVE-2026-1001'],
                                          'seen': {'https://news.example.test/wave': '2026-10-31'}}})
    l2 = research.Layer(aa, two, issues, KINDS, os.path.join(tmp, 'digests'))
    page2 = desk.desk_page(l2)
    check('desk: a CVE carried by two stories in the queue gets one checkbox',
          len(l2.queue()) == 2 and page2.count('data-kind="update"') == 1, (len(l2.queue()), page2.count('data-kind="update"')))
    check('desk: the report page anchors to the entry that carries the checkbox',
          l2.queue_anchor('CVE-2026-1001') == 'q-' + l2.queue()[0]['story'])

    # --- the compact desk (2026-11-18, the analyst's picks from a review of the desk): Research
    # behind the coverage folds into the Research on file table, candidates are table rows, one
    # per story or per item, and How this page works sits under the content ---------------------
    def between(page, start, end):
        """page from start to end, or '' when either is missing (the checks then fail, not crash)."""
        i, j = page.find(start), page.find(end)
        return page[i:j] if 0 <= i < j else ''

    def onfile_of(page):
        return between(page, 'id="desk-onfile"', 'id="desk-how"')

    def cands_of(page):
        return between(page, 'id="desk-candidates"', 'id="desk-onfile"')

    def part(text, start, end='</tbody>'):
        return text.split(start)[1].split(end)[0] if start in text else ''

    cpage = desk.desk_page(layer)
    ofs = onfile_of(cpage)
    check('compact: no separate Research behind the coverage section; its rows open the Research on file table',
          '<h2 class="display">Research behind the coverage</h2>' not in cpage and 'class="dsec" id="desk-behind"' not in cpage
          and '<tbody id="desk-behind"' in ofs and ofs.index('<tbody id="desk-behind"') < ofs.index('<tbody class="rest"'),
          ofs[:1500])
    behind_body = part(ofs, '<tbody id="desk-behind"')
    rest_body = part(ofs, '<tbody class="rest"')
    check('compact: each CVE has one row, the behind one under the behind rows with its update checkbox, the others below',
          cpage.count('<tr id="f-CVE-2026-1001"') == 1 and '<tr id="f-CVE-2026-1001"' in behind_body
          and 'data-kind="update"' in behind_body.split('<tr id="f-CVE-2026-1001"')[1].split('</tr>')[0]
          and '<tr id="f-CVE-2026-1003"' in rest_body and 'data-kind="update"' not in rest_body, behind_body[:2000])
    story_row = behind_body.split('id="q-cve-2026-1001"')[1].split('</tr>')[0] if 'id="q-cve-2026-1001"' in behind_body else ''
    check('compact: the story row keeps the report page\'s anchor and every reason the card gave: items since, cited page, '
          'KEV since, posts, and the lane',
          'Acme Gateway' in story_row and '2 items dated after' in story_row and 'already cites' in story_row
          and 'CISA added CVE-2026-1001 to KEV on Oct 29' in story_row and '1 social post' in story_row
          and 'class="lane-chip"' in story_row, story_row)
    check('compact: the story row keeps the leave-behind note for a published report and the source count',
          'an update would leave that copy behind' in behind_body and '2 sources' in behind_body, behind_body[:2000])
    fold = behind_body.split('class="hfold"')[1].split('</button>')[0] if 'class="hfold"' in behind_body else ''
    ctl = fold.split('aria-controls="')[1].split('"')[0] if 'aria-controls="' in fold else '@none'
    check('compact: the leads fold under a button that names their counts and opens a hidden row holding them',
          'aria-expanded="false"' in fold and 'Leads for the update: 1 research-team page, 1 news or agency item, 1 post'
          in fold and ('<tr class="hrow" id="%s" hidden>' % ctl) in behind_body
          and NEWS in behind_body.split('id="%s"' % ctl)[1].split('</tr>')[0]
          and 'bsky.example.test/post/1' in behind_body.split('id="%s"' % ctl)[1].split('</tr>')[0], fold)
    check('compact: the contents list keeps the behind count, under Research on file',
          '<li class="sub"><a href="#desk-behind">Behind the coverage <span class="n">1</span></a></li>' in cpage
          and '>Research behind the coverage <span' not in cpage
          and cpage.index('href="#desk-candidates"') < cpage.index('href="#desk-onfile"') < cpage.index('href="#desk-behind"'),
          cpage.split('aria-label="On your desk"')[1][:900])
    check('compact: the sections run priority test, candidates, then Research on file',
          cpage.index('id="desk-priority"') < cpage.index('id="desk-candidates"') < cpage.index('id="desk-onfile"'))
    page2c = desk.desk_page(l2)
    check('compact: a CVE in two queued stories keeps one row and one checkbox, and the second story says it is listed above',
          page2c.count('<tr id="f-CVE-2026-1001"') == 1 and page2c.count('data-kind="update"') == 1
          and 'CVE-2026-1001 is listed above' in page2c, page2c.count('<tr id="f-CVE-2026-1001"'))
    quiet_page = desk.desk_page(research.Layer(aa, quiet, issues, KINDS, os.path.join(tmp, 'digests')))
    check('compact: with nothing behind, the table says so and lists everything once',
          'Nothing behind the coverage' in onfile_of(quiet_page) and '<tbody id="desk-behind"' in quiet_page
          and quiet_page.count('<tr id="f-CVE-2026-1001"') == 1
          and '<li class="sub"><a href="#desk-behind">Behind the coverage <span class="n">0</span></a></li>' in quiet_page)

    empty_aa = os.path.join(tmp, 'empty-analysis')
    os.makedirs(os.path.join(empty_aa, research.RESEARCH_DIR))
    empty_page = desk.desk_page(research.Layer(empty_aa, {}, {}, KINDS, os.path.join(tmp, 'digests')))
    check('compact: with no research, no issue and no candidates the desk still renders each part, with no '
          'empty rows or fold buttons',
          'Nothing behind the coverage' in empty_page and '<tbody class="rest"></tbody>' in empty_page
          and 'No CVE on this week\'s triage lists lacks research.' in empty_page and 'class="hfold"' not in empty_page
          and 'id="desk-how"' in empty_page, onfile_of(empty_page)[:800])

    cs = cands_of(cpage)
    check('compact: candidates are rows of one table, with the lane, the CVE checkboxes and a headline fold',
          '<table class="dtable cands">' in cs and 'class="dcard"' not in cs and cs.count('<tr class="crow"') == 1
          and 'data-text="CVE-2026-2002 (Acme Gateway SSO)"' in cs and 'class="lane-chip"' in cs
          and 'Headlines: 1 item' in cs.split('class="hfold"')[1].split('</button>')[0], cs[:1500])
    check('compact: the same-product pointer rides on the candidate row',
          'Research on file for a CVE of the same product: CVE-2026-1001.' in cs, cs[:1500])

    # the ONLYOFFICE shape (Nov 16): one Rapid7 post named five CVEs and no product, so five
    # bare-id stories held the same single item and the desk showed five identical cards
    OO = 'https://rapid7.example.test/onlyoffice-five'
    OTHER = 'https://news.example.test/lone-bare'
    oo_stories = dict(STORIES)
    for n in ('4001', '4002', '4003'):
        oo_stories['cve-2026-' + n] = {'title': 'CVE-2026-' + n, 'keys': ['CVE-2026-' + n], 'first_seen': '2026-10-31',
                                       'seen': {OO: '2026-10-31'}}
    oo_stories['cve-2026-4004'] = {'title': 'CVE-2026-4004', 'keys': ['CVE-2026-4004'], 'first_seen': '2026-10-31',
                                   'seen': {OTHER: '2026-10-31'}}
    oo_stories['cve-2026-4005'] = {'title': 'CVE-2026-4005', 'keys': ['CVE-2026-4005'], 'first_seen': '2026-10-31',
                                   'seen': {}}
    oo_stories['cve-2026-4006'] = {'title': 'CVE-2026-4006', 'keys': ['CVE-2026-4006'], 'first_seen': '2026-10-31',
                                   'seen': {}}
    oo_issue = issue_for('2026-10-31', ['CVE-2026-4001', 'CVE-2026-4002', 'CVE-2026-4003', 'CVE-2026-4004',
                                        'CVE-2026-4005', 'CVE-2026-4006', 'CVE-2026-2002'])
    next(ln for ln in oo_issue['lanes'] if ln['key'] == 'new')['compact'] = [
        dict(row('Rapid7', 'Five <flaws> in ONLYOFFICE Docs', OO, 'Oct 31'), story='cve-2026-4001'),
        dict(row('Rapid7', 'Five <flaws> in ONLYOFFICE Docs', OO, 'Oct 31'), story='cve-2026-4002'),
        dict(row('Rapid7', 'Five <flaws> in ONLYOFFICE Docs', OO, 'Oct 31'), story='cve-2026-4003'),
        dict(row('The Example News', 'A lone bare flaw', OTHER, 'Oct 31'), story='cve-2026-4004')]
    oo_layer = research.Layer(aa, oo_stories, {'2026-10-31': oo_issue}, dict(KINDS, Rapid7='research'),
                              os.path.join(tmp, 'digests'))
    oo = oo_layer.candidates()
    check('candidates: stories holding the very same items are one group, every CVE kept in triage order',
          [g['cves'] for g in oo if 'CVE-2026-4001' in g['cves']] == [['CVE-2026-4001', 'CVE-2026-4002', 'CVE-2026-4003']]
          and sum(len(g['cves']) for g in oo) == 7, [g['cves'] for g in oo])
    check('candidates: stories with other items, or with no items at all, stay apart',
          ['CVE-2026-4004'] in [g['cves'] for g in oo] and ['CVE-2026-4005'] in [g['cves'] for g in oo]
          and ['CVE-2026-4006'] in [g['cves'] for g in oo] and ['CVE-2026-2002'] in [g['cves'] for g in oo],
          [g['cves'] for g in oo])
    check('desk count: still one per CVE after the merge', oo_layer.desk_count() == 7 + len(oo_layer.queue()) and
          sum(len(e['cves']) for e in oo_layer.queue()) == len(oo_layer.queue()), oo_layer.desk_count())
    oocs = cands_of(desk.desk_page(oo_layer))
    oo_row = [r for r in oocs.split('<tr class="crow"')[1:] if 'CVE-2026-4001' in r]
    oo_row = oo_row[0].split('</tr>')[0] if oo_row else ''
    check('desk: the merged row is titled by its headline, escaped, with a checkbox per CVE naming that headline',
          'Five &lt;flaws&gt; in ONLYOFFICE Docs' in oo_row and '<flaws>' not in oocs
          and oo_row.count('data-kind="triage"') == 3
          and 'data-text="CVE-2026-4003 (Five &lt;flaws&gt; in ONLYOFFICE Docs)"' in oo_row, oo_row)
    check('desk: five candidate rows for seven CVEs, and every fold button controls its own hidden row',
          oocs.count('<tr class="crow"') == 5
          and len(set(x.split('"')[0] for x in oocs.split('aria-controls="')[1:])) == oocs.count('aria-controls="')
          and all(('id="%s" hidden' % x.split('"')[0]) in oocs for x in oocs.split('aria-controls="')[1:]),
          oocs.count('<tr class="crow"'))

    # code review, 2026-11-18: one article naming two products opens a story per product, and
    # merging those labeled each CVE with both names in the copied triage request
    FI = 'https://news.example.test/fortios-and-epmm'
    pp_stories = dict(STORIES, **{
        'fortinet-fortios': {'title': 'Fortinet FortiOS', 'keys': ['CVE-2026-6001'], 'first_seen': '2026-10-31',
                             'seen': {FI: '2026-10-31'}},
        'ivanti-epmm': {'title': 'Ivanti EPMM', 'keys': ['CVE-2026-6002'], 'first_seen': '2026-10-31',
                        'seen': {FI: '2026-10-31'}},
        # a bare-id story titled by a CVE that has research, holding two candidates
        'cve-2026-1002-wave': {'title': 'CVE-2026-1002', 'keys': ['CVE-2026-5001', 'CVE-2026-5002'],
                               'first_seen': '2026-10-28', 'seen': {'https://news.example.test/wave2': '2026-10-28'}}})
    pp_layer = research.Layer(aa, pp_stories, {'2026-10-31': issue_for('2026-10-31', [
        'CVE-2026-6001', 'CVE-2026-6002', 'CVE-2026-5001', 'CVE-2026-5002'])}, KINDS, os.path.join(tmp, 'digests'))
    pp = pp_layer.candidates()
    check('candidates: stories named for different products never merge, even holding the same item',
          ['CVE-2026-6001'] in [g['cves'] for g in pp] and ['CVE-2026-6002'] in [g['cves'] for g in pp],
          [(g['title'], g['cves']) for g in pp])
    ppcs = cands_of(desk.desk_page(pp_layer))
    check('desk: each product\'s triage request names only its own product',
          'data-text="CVE-2026-6002 (Ivanti EPMM)"' in ppcs and 'Fortinet FortiOS, Ivanti EPMM' not in ppcs, ppcs[:600])
    check('desk: a bare-titled row is named by its own first CVE, not a titling CVE that has research',
          'CVE-2026-5001 and 1 more' in ppcs and 'CVE-2026-1002 and' not in ppcs, ppcs[:2000])
    check('compact: a CVE in two queued stories is counted once in the contents list and the masthead count',
          '<li class="sub"><a href="#desk-behind">Behind the coverage <span class="n">1</span></a></li>' in page2c
          and l2.behind_count() == 1 and l2.desk_count() == 1 + sum(len(g['cves']) for g in l2.candidates()),
          (l2.behind_count(), l2.desk_count()))
    st_layer = research.Layer(aa, STORIES, issues, KINDS, os.path.join(tmp, 'digests'))
    st_layer.research['CVE-2026-1001']['report'] = dict(st_layer.research['CVE-2026-1001']['report'], date='2026-10-01')
    st_body = part(onfile_of(desk.desk_page(st_layer)), '<tbody id="desk-behind"')
    check('compact: a published report already older than its research is said to be behind now, not left behind '
          'by an update', 'older than its research, so that copy is already behind' in st_body
          and 'would leave that copy behind' not in st_body, st_body[:1500])

    # ui review, 2026-11-18
    check('ui: a shared candidate row links every story it stands for',
          all(('href' in oo_row and 'CVE-2026-%s</a>' % n in oo_row) for n in ('4002', '4003'))
          and 'Also on Bugatu as' in oo_row, oo_row)
    check('ui: the CVE rows come before the folded leads, so opening them never pushes the tick boxes down',
          behind_body.index('<tr id="f-CVE-2026-1001"') < behind_body.index('<tr class="hrow"'), behind_body[:1500])
    zero_q = research.Layer(aa, dict(STORIES, **{'cve-2026-1001': dict(STORIES['cve-2026-1001'], seen={
        OLD_NEWS: '2026-10-21', NEWS.lower(): '2026-10-30'})}), {'2026-10-31': dict(
            issues['2026-10-31'], lanes=[dict(ln, cards=[dict(c, social=[]) for c in ln.get('cards', [])])
                                         for ln in issues['2026-10-31']['lanes']])}, KINDS, os.path.join(tmp, 'digests'))
    zb = part(onfile_of(desk.desk_page(zero_q)), '<tbody id="desk-behind"')
    check('ui: the leads button leaves out the kinds it has none of',
          'Leads for the update: 1 news or agency item</button>' in zb and '0 research' not in zb and '0 post' not in zb,
          zb[:1500])
    check('ui: group headers head row groups, the tray announces only its count and message, focus clears the tray',
          'scope="rowgroup"' in cpage and 'scope="colgroup"' not in cpage and '<div class="tray">' in cpage
          and '<span class="tcount" aria-live="polite">' in cpage and 'html:has(body.in-desk){scroll-padding-bottom:100px}'
          in desk.CSS and 'body.in-desk .lane-chip{white-space:nowrap}' in desk.CSS)
    check('ui: the masthead line names the sections in page order',
          'Your queue: candidates for research, then everything on file' in cpage)

    check('compact: How this page works sits under the content, inside main, and the desk has no side column',
          'id="desk-how"' in cpage and cpage.index('id="desk-onfile"') < cpage.index('id="desk-how"') < cpage.index('</main>')
          and '<aside>' not in cpage and 'AI-drafted' in cpage.split('id="desk-how"')[1], cpage[-2500:])
    check('compact: the desk takes two columns on its own body class, and the shared layout rule is untouched',
          'body.in-desk .layout{grid-template-columns:240px minmax(0,1fr)}' in desk.CSS
          and 'grid-template-columns:240px minmax(0,1fr) 320px' in issue.CSS
          and '.layout{grid-template' not in desk.CSS.replace('body.in-desk .layout{grid-template', ''))
    check('compact: CVE ids in the desk tables do not break across lines',
          'table.dtable td.mono,table.dtable td.nw{white-space:nowrap}' in desk.CSS and 'class="dtable onfile"' in cpage)
    check('compact: the page script opens and closes the folded rows',
          "querySelectorAll('button.hfold')" in desk.TRAY_SCRIPT and 'aria-expanded' in desk.TRAY_SCRIPT)

    # --- a reported CVE's id chip links its report, with its Exploitation Status under the
    # chips, and Recent reports sits above the KEV panel (since 2026-11-04) -----------------
    base = os.path.join(tmp, 'digests')
    try:
        issue.LOCAL = desk.Overlay(layer, base)
        daily_on = issue.render_daily(issues['2026-10-31'])
        both = issue.card(card('two-reports', 'Two reports', ['CVE-2026-1001', 'CVE-2026-1003'], []))
        one_of = issue.card(card('one-of-two', 'One of two', ['CVE-2026-1002', 'CVE-2026-1001'], []))
    finally:
        issue.LOCAL = None
    acme_card = daily_on.split('id="cve-2026-1001"')[1].split('</article>')[0]
    zeta_card = daily_on.split('id="cve-2026-1002"')[1].split('</article>')[0]
    chips = acme_card.split('<div class="chips">')[1].split('</div>')[0]
    check('cards: a reported CVE\'s id chip is the link to its report, ending in a Report tag, and the id shows once',
          chips.count('class="chip mono rep-id"') == 1 and 'href="../research-outputs/desk/reports/CVE-2026-1001.html"'
          in chips and '<span class="rid">CVE-2026-1001</span><span class="rtag">Report</span>' in chips
          and chips.count('CVE-2026-1001<') == 1, chips)
    check('cards: no separate Report chip any more', 'rep-chip' not in daily_on, chips)
    check('cards: a card with one report shows two rows under the chips, Exploitation Status and its chip, then '
          'Zero-Day and No, with no CVE id and no report date (the analyst, 2026-11-12)',
          '<p class="rep-status one"><span class="rs-lbl">Exploitation Status</span><span class="rs-val">'
          '<span class="gw g-suspected">Suspected</span></span><span class="rs-lbl">Zero-Day</span>'
          '<span class="rs-val"><span class="zd">No</span></span></p>' in acme_card
          and 'not a zero-day' not in acme_card and 'report Oct 28' not in acme_card
          and '<span class="mono">CVE-2026-1001</span>' not in acme_card, acme_card[:900])
    check('cards: nothing else of the layer rides on the card: no box, desk line or lock',
          'rep-box' not in daily_on and 'Your research on this story' not in daily_on and 'LOCAL ONLY' not in acme_card
          and 'Behind the coverage' not in acme_card, acme_card[:400])
    check('cards: a CVE with research but no report gets a plain chip and no status line',
          'rep-id' not in zeta_card and 'rep-status' not in zeta_card, zeta_card[:400])
    check('cards: with two reports, both chips link and the status block gives one row per CVE: its id, chip and '
          'Zero-Day',
          both.count('rep-id') == 2 and '<span class="rs-lbl rs-all">Exploitation Status</span>' in both
          and '<span class="mono">CVE-2026-1001</span><span class="rs-val"><span class="gw g-suspected">Suspected'
          '</span> <span class="zdp"><span class="zk">Zero-Day</span> <span class="zd">No</span></span></span>' in both
          and '<span class="mono">CVE-2026-1003</span>' in both and '<p class="rep-status multi">' in both, both[:900])
    check('cards: the status block stays inside narrow weekly cards (UI review, 2026-11-12: on the three-column '
          'weekly grid the chip spilled past the card): the one-report label column may wrap before the chip '
          'overflows, and a two-report block stacks each id over its chip on a card under 300px',
          'p.rep-status.one{grid-template-columns:minmax(min-content,max-content) minmax(max-content,1fr)}' in issue.CSS
          and 'article.wrow{container-type:inline-size}' in issue.CSS
          and '@container (max-width:300px){p.rep-status.multi>.mono,p.rep-status.multi>.rs-val{grid-column:1/-1}}'
          in issue.CSS and 'p.rep-status .zk{color:inherit' in issue.CSS)
    check('cards: one reported CVE among several ids: only its chip links, the status line names no id',
          one_of.count('rep-id') == 1 and '<span class="rid">CVE-2026-1001</span>' in one_of
          and '<span class="chip mono">CVE-2026-1002</span>' in one_of and 'rs-all' not in one_of,
          one_of[:900])
    aside = daily_on.split('<aside>')[1].split('</aside>')[0]
    check('daily: Recent reports is the first panel of the side column, above Added to CISA KEV, newest first, '
          'linking each report',
          aside.startswith('<section class="panel rep-panel">') and 'Recent reports' in aside
          and ('Added to CISA KEV' not in aside or aside.index('Recent reports') < aside.index('Added to CISA KEV'))
          and aside.index('CVE-2026-1001') < aside.index('CVE-2026-1003')
          and 'href="../research-outputs/desk/reports/CVE-2026-1003.html"' in aside, aside[:900])
    off_page = issue.render_daily(issues['2026-10-31'])
    check('cards: with the layer off and nothing published, no report link, status line or Recent reports panel',
          'class="chip mono rep-id"' not in off_page and 'class="rep-status' not in off_page
          and '>Recent reports<' not in off_page)

    # --- reports published on GitHub show on the public pages (since 2026-11-04) ---------
    index = ('| CVE | Report | Exploitation Status | Zero-Day | Report date | Last updated |\n|---|---|---|---|---|---|\n'
             '| CVE-2026-1001 | [AcmeShell upload flaw](reports/CVE-2026-1001_Acme_assisted-report.md) | Confirmed '
             '| No | 2026-10-29 | 2026-10-30 |\n'
             '| CVE-2026-1009 | [Old thing](reports/CVE-2026-1009_Old_assisted-report.md) | No Known | not stated '
             '| 2026-09-01 | 2026-09-01 |\n')
    pub = published.parse_index(index)
    check('published: the README index parses to CVE, title, status, date, the Bugatu page and the GitHub copy',
          pub['CVE-2026-1001'] == {'title': 'AcmeShell upload flaw', 'status': 'Confirmed', 'zero_day': 'No',
                                   'date': '2026-10-29',
                                   'file': 'reports/CVE-2026-1001_Acme_assisted-report.md', 'local': False,
                                   'href': 'reports/CVE-2026-1001.html',
                                   'github': 'https://github.com/nguyenaax/cve-reports/blob/main/reports/'
                                             'CVE-2026-1001_Acme_assisted-report.md'}
          and pub['CVE-2026-1009']['status'] == 'No Known' and len(pub) == 2, pub)
    check('published: no clone, or a folder that is not one, means none',
          published.load(None) == {} and published.load(tmp) == {}
          and published.repo_dir({published.ENV: tmp}) is None)
    try:
        issue.PUBLISHED = pub
        pub_page = issue.render_daily(issues['2026-10-31'])
        pub_week = issue.render_weekly(issue.build_weekly(issues, '2026-10-31'))
        issue.LOCAL = desk.Overlay(layer, base)
        mixed = issue.render_daily(issues['2026-10-31'])
    finally:
        issue.LOCAL = None
        issue.PUBLISHED = {}
    pub_card = pub_page.split('id="cve-2026-1001"')[1].split('</article>')[0]
    pub_aside = pub_page.split('<aside>')[1].split('</aside>')[0]
    check('public: with the layer off, a published report\'s chip links its Bugatu page and its status shows',
          'class="chip mono rep-id" href="%s"' % pub['CVE-2026-1001']['href'] in pub_card
          and '<span class="gw g-confirmed">Confirmed</span>' in pub_card and 'report Oct 29' not in pub_card
          and '<span class="rs-lbl">Zero-Day</span><span class="rs-val"><span class="zd">No</span></span>' in pub_card,
          pub_card[:900])
    check('public: Recent reports chips each status the way the cards do, with its Zero-Day beside it, and none '
          'where the README index gives no answer (2026-11-12)',
          '<span class="rs-st"><span class="gw g-confirmed">Confirmed</span> <span class="zdp"><span class="zk">Zero-Day'
          '</span> <span class="zd">No</span></span></span>' in pub_aside
          and '<span class="rs-st"><span class="gw g-no-known">No Known</span></span>' in pub_aside, pub_aside[:1500])
    check('public: Recent reports heads the side column with the published reports, newest first, and no LOCAL ONLY',
          pub_aside.startswith('<section class="panel rep-panel">')
          and pub_aside.index('CVE-2026-1001') < pub_aside.index('CVE-2026-1009')
          and '<a href="reports/index.html">All published reports (2)</a>' in pub_aside
          and 'github.com' not in pub_aside and 'LOCAL ONLY' not in pub_page, pub_aside[:900])
    check('public: the weekly page shows the same',
          'class="chip mono rep-id" href="reports/CVE-2026-1001.html"' in pub_week
          and '>Recent reports<' in pub_week and 'LOCAL ONLY' not in pub_week)
    mixed_card = mixed.split('id="cve-2026-1001"')[1].split('</article>')[0]
    mixed_aside = mixed.split('<aside>')[1].split('</aside>')[0]
    check('mixed: with the layer on, a published report links its Bugatu page and shows the published status, '
          'not the local copy', 'href="reports/CVE-2026-1001.html"' in mixed_card
          and 'desk/reports/CVE-2026-1001.html' not in mixed_card
          and '<span class="gw g-confirmed">Confirmed</span>' in mixed_card,
          mixed_card[:900])
    check('mixed: an unpublished report still links the page on this computer and wears LOCAL ONLY in the panel',
          'desk/reports/CVE-2026-1003.html' in mixed_aside and '<span class="lock">LOCAL ONLY</span>' in mixed_aside
          and 'Unpublished ones on your desk' in mixed_aside, mixed_aside[:1200])
    # --- each published report gets its own Bugatu page (since 2026-11-04) -----------------
    pub_md = report_md('Confirmed', '2026-10-29', '2026-10-28')
    rp = reportpages.page('CVE-2026-1001', pub['CVE-2026-1001'], pub_md, issues)
    check('report page: the published copy renders with its sections, folded timeline and status, AI-drafted label',
          'Acme Gateway flaw' in rp and 'Show all 2 events' in rp and 'id="s-root-cause"' in rp
          and '<span class="gw g-confirmed">Confirmed</span>' in rp and '<span class="fk">Report</span> Oct 29' in rp and 'AI-drafted' in rp
          and 'Shown as published' in rp, rp[:1500])
    # the reviewed label follows the copy the analyst read, by fingerprint (2026-12-02)
    check('report page: a report the analyst has not read keeps "for working use and not reviewed"',
          'research for working use and not reviewed. Shown as published' in rp
          and 'reviewed by the analyst' not in rp, rp[:1500])
    saved_reviewed = dict(reportpages.REVIEWED)
    try:
        reportpages.REVIEWED['CVE-2026-1001'] = hashlib.sha256(pub_md.encode('utf-8')).hexdigest()
        read_rp = reportpages.page('CVE-2026-1001', pub['CVE-2026-1001'], pub_md, issues)
        check('report page: the copy the analyst read says reviewed by the analyst, never "not reviewed"',
              'research and reviewed by the analyst. Shown as published' in read_rp and 'not reviewed' not in read_rp
              and 'working use' not in read_rp, read_rp[:1500])
        one_byte = reportpages.page('CVE-2026-1001', pub['CVE-2026-1001'], pub_md + ' ', issues)
        check('report page: a republished copy that differs by one byte falls back to "not reviewed"',
              'for working use and not reviewed' in one_byte and 'reviewed by the analyst' not in one_byte)
        check('report page: the fingerprint is per CVE, so the same text under another CVE is not reviewed',
              not reportpages.reviewed('CVE-2026-1009', pub_md) and reportpages.reviewed('CVE-2026-1001', pub_md)
              and not reportpages.reviewed('CVE-2026-1001', None) and not reportpages.reviewed('CVE-2026-1001', ''))
    finally:
        reportpages.REVIEWED.clear()
        reportpages.REVIEWED.update(saved_reviewed)
    check('report page: the 7 showcase reports carry a full sha256 fingerprint each',
          len(reportpages.REVIEWED) == 7 and all(k.startswith('CVE-') and len(v) == 64
                                                  and all(c in '0123456789abcdef' for c in v)
                                                  for k, v in reportpages.REVIEWED.items()))
    check('report page: the public labels are not the desk\'s, which keeps "not reviewed" for frozen reports',
          'not reviewed' not in reportpages.LABEL and 'not reviewed' not in reportpages.INDEX_LABEL
          and 'not reviewed' in reportpages.UNREVIEWED_LABEL and 'not reviewed' in reportpages.UNREVIEWED_INDEX_LABEL
          and 'not reviewed' in desk.AI_NOTE)
    check('report page: public, so no LOCAL ONLY, no desk link, no research capture date and no GitHub link',
          'LOCAL ONLY' not in rp and 'desk-link' not in rp and 'Research captured' not in rp
          and 'github.com' not in rp and 'Since this research' not in rp)
    check('report page: carries the report styles without the private layer',
          '.rep-body{' in rp and '.desk-link{' not in rp and '--desk-band' not in rp)
    check('report page: links back to the story card that carries the CVE, at its newest issue',
          '<a href="../2026-10-31.html#cve-2026-1001">Acme Gateway</a>' in rp and 'href="index.html"' in rp, rp)
    def facts_of(page):
        return page.split('<div class="facts">')[1].split('</div>')[0]

    check('report page: an older report keeps its Exploitation Status and Zero-Day at the head of the one line under '
          'the title, then the report date, and a report with no CVSS row gets no CVSS; the label says Bugatu changes '
          'nothing (2026-11-10: a thin line, not tiles; 2026-11-12: Zero-Day its own item)',
          facts_of(rp) == '<p class="fline"><span class="fi"><span class="fk">Exploitation Status</span> '
          '<span class="gw g-confirmed">Confirmed</span></span><span class="fi"><span class="fk">Zero-Day</span> '
          '<span class="zd">No</span></span><span class="fi"><span class="fk">Report</span> Oct 29</span></p>'
          and 'Shown as published; Bugatu changes nothing in it.' in rp, facts_of(rp))
    # --- the CVSS row moves to the top of Bugatu's report pages (since 2026-11-05) ---------
    vec31 = 'CVSS:3.1/<wbr>AV:N/<wbr>AC:L/<wbr>PR:N/<wbr>UI:N/<wbr>S:U/<wbr>C:H/<wbr>I:H/<wbr>A:H'
    acme_tile = ('<p class="fline"><span class="fi fcv"><span class="fk">CVSS</span> <span class="cvs"><span class="cs">'
                 '<strong>9.8 Critical</strong> <span class="by">(Acme)</span></span> <code class="vec">%s</code></span>'
                 '</span></p>' % vec31)
    for shape in ('foot', 'head'):
        cp = reportpages.page('CVE-2026-1001', pub['CVE-2026-1001'],
                              report_md('Confirmed', '2026-10-29', '2026-10-28', facts=shape), issues)
        block = facts_of(cp)
        check('report page (%s key facts): one score is one CVSS row on its own line under the report date, score '
              'and severity bold, the provider beside them once and the vector to the right, wrapping only at a '
              'slash; no second line of vectors, and the block sits above the bottom line (2026-11-12)' % shape,
              block.endswith(acme_tile) and block.index('>Report<') < block.index('>CVSS<')
              and block.count('<p class="fline">') == 2 and block.count('(Acme)') == 1 and 'Acme</span>' not in block
              and 'vecs' not in cp and 'class="vl"' not in cp
              and cp.index('<div class="facts">') < cp.index('<blockquote'), block)
        check('report page (%s key facts): the row leaves the table; Affected and Minimum safe build stay' % shape,
              '>CVSS</t' not in cp and cp.count('CVSS:3.1/') == 1 and '<th scope="row">Affected</th>' in cp
              and '<th scope="row">Minimum safe build</th>' in cp and ('id="s-key-facts"' in cp) == (shape == 'foot'),
              cp[:2500])
        check('report page (%s key facts): the label names the move' % shape,
              'Shown as published, with its CVSS row moved to the top; Bugatu changes nothing else in it.' in cp)
    # the key-facts header is "Fact | Detail" since 2026-11-18: the table is still found, the
    # CVSS row still moves to the top and the header is not shown, as with the blank one
    labeled_md = report_md('Confirmed', '2026-10-29', '2026-10-28', facts='foot').replace(
        '| | |\n|---|---|\n| Affected', '| Fact | Detail |\n|:---|:---|\n| Affected', 1)
    lp = reportpages.page('CVE-2026-1001', pub['CVE-2026-1001'], labeled_md, issues)
    check('report page (labeled key-facts header): the CVSS row moves to the top, the other rows stay as label and '
          'value rows, and the header is not printed (2026-11-18)',
          '| Fact | Detail |' in labeled_md and facts_of(lp).endswith(acme_tile) and '>CVSS</t' not in lp
          and '<th scope="row">Affected</th>' in lp and '<th>Fact</th>' not in lp and '<tbody class="kv">' in lp,
          lp[:2500])
    check('report page (labeled key-facts header): each label is a row header, so a screen reader announces it with '
          'its value, and its value stays a plain cell (UI review, 2026-11-18)',
          '<tr><th scope="row">Affected</th><td>' in lp and '<td>Affected</td>' not in lp, lp[:2500])
    check('report page (labeled key-facts header): the label says the header row is left out (UI review, 2026-11-18)',
          'Shown as published, with its CVSS row moved to the top and its Key Facts header row left out; '
          'Bugatu changes nothing else in it.' in lp, lp[:3000])
    check('report page (blank key-facts header): the label does not claim a header was left out',
          'header row left out' not in reportpages.page('CVE-2026-1001', pub['CVE-2026-1001'],
                                                        report_md('Confirmed', '2026-10-29', '2026-10-28',
                                                                  facts='foot'), issues))
    tl = desk.report_parts('# T\n\n## Timeline of Events\n\n| Date | Event |\n|:---|:---|\n| 2026-10-01 | Disclosed |\n')[3]
    check('report page: a table with a header keeps plain cells, no row headers, and a left-aligned rule row reads '
          'as a rule row (2026-11-19)',
          '<th>Date</th>' in tl and '<td>2026-10-01</td><td>Disclosed</td>' in tl and 'scope="row"' not in tl
          and ':---' not in tl, tl)
    two = report_md('Confirmed', '2026-10-29', '2026-10-28', facts='foot').replace(
        '(Acme) |', '(Acme); 9.3 Critical, `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` (assessed) |')
    two_tile = facts_of(reportpages.page('CVE-2026-1001', pub['CVE-2026-1001'], two, issues))
    check('report page: a CNA score and the research\'s assessed score are two CVSS rows, in the report\'s order, each '
          'its score, its provider once and its own vector beside it (2026-11-12: "is 2 places really necessary?")',
          two_tile.count('<strong>') == 2 and two_tile.count('<span class="cs">') == 2
          and two_tile.count('<code class="vec">') == 2 and two_tile.count('(Acme)') == 1
          and two_tile.count('assessed') == 1 and two_tile.count('<span class="fk">CVSS</span>') == 1
          and two_tile.index('(Acme)') < two_tile.index('CVSS:3.1/') < two_tile.index('(assessed)')
          < two_tile.index('CVSS:4.0/')
          and '<span class="by">(Acme)</span></span> <code class="vec">%s</code> <span class="cs"><strong>9.3 Critical'
          '</strong> <span class="by">(assessed)</span></span> <code class="vec">CVSS:4.0/<wbr>AV:N/<wbr>' % vec31
          in two_tile and 'vecs' not in two_tile, two_tile)
    odd = report_md('Confirmed', '2026-10-29', '2026-10-28', facts='foot').replace(
        '9.8 Critical, `CVSS:3.1', '9.8 Critical per Acme, `CVSS:3.1')
    odd_tile = facts_of(reportpages.page('CVE-2026-1001', pub['CVE-2026-1001'], odd, issues))
    check('report page: a CVSS cell in another shape shows as written on the CVSS line under the report date, not '
          'taken apart into rows',
          odd_tile.endswith('<span class="fk">Report</span> Oct 29</span></p><p class="fline"><span class="fi fcv">'
                            '<span class="fk">CVSS</span> <span class="cv">9.8 Critical per Acme, <code>CVSS:3.1/AV:N/AC:L/'
                            'PR:N/UI:N/S:U/C:H/I:H/A:H</code> (Acme)</span></span></p>')
          and odd_tile.count('<p class="fline">') == 2 and 'class="cvs"' not in odd_tile
          and 'class="vec"' not in odd_tile, odd_tile)
    check('facts: with no date and no status the CVSS line stands alone, with no empty line above it',
          desk.facts('Confirmed', '9.8 Critical, `CVSS:3.1/AV:N` (Acme)', [('Report', '')], False)
          == '<div class="facts"><p class="fline"><span class="fi fcv"><span class="fk">CVSS</span> <span class="cvs">'
          '<span class="cs"><strong>9.8 Critical</strong> <span class="by">(Acme)</span></span> <code class="vec">'
          'CVSS:3.1/<wbr>AV:N</code></span></span></p></div>')
    check('cvss_entries: the skill\'s shape parses into parts; one entry in another shape makes the whole cell None',
          desk.cvss_entries('7.8 Important, `CVSS:3.1/AV:L` (Microsoft); 8.5 High, `CVSS:4.0/AV:L` (assessed)')
          == [('7.8', 'Important', 'CVSS:3.1/AV:L', 'Microsoft'), ('8.5', 'High', 'CVSS:4.0/AV:L', 'assessed')]
          and desk.cvss_entries('7.8 Important, `CVSS:3.1/AV:L` (Microsoft); 8.5 High (assessed)') is None
          and desk.cvss_entries('') is None)
    # step 2 of the cve-reports go-public prep (report skill version 2026-11-25.2): each assessed
    # score's reasoning rides with its CVSS entry as a closed dropdown and never shows in Key Facts;
    # the IoC Context column and the published lists under the table render (AC-18 to AC-23)
    why31 = ('Availability High (A:H) because one request <img src=x onerror=alert(1)> restarts it, '
             '[a](javascript:alert(1)) ![p](https://evil.example/p.png) and Attack Requirements Present (`AT:P`).')
    why40 = 'Attack Requirements Present (AT:P) because the attack needs a gadget library on the class path.'
    vec31 = 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H'
    vec40 = 'CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'
    kf = ('# CVE-2026-1001: T\n\n## Key Facts\n\n| Fact | Detail |\n|:---|:---|\n'
          '| CVSS | none published (Acme); 8.1 High, `%s` (assessed); 9.2 Critical, `%s` (assessed) |\n'
          '| Assessed 3.1 reasoning | %s |\n| Assessed 4.0 reasoning | %s |\n| Minimum safe build | 1.2.3 |\n'
          % (vec31, vec40, why31.replace('|', '\\|'), why40))
    try:
        rp6 = desk.report_parts(kf)
        reasons = rp6[5] if len(rp6) > 5 else None
        check('AC-18: the reasoning rows leave Key Facts with the CVSS row, and the other rows stay',
              'reasoning' not in rp6[3] and 'Minimum safe build' in rp6[3] and reasons
              and set(reasons) == {'3.1', '4.0'}, rp6[3])
        tile = desk.facts('Confirmed', rp6[4], [('Report', '')], False, reasons=reasons)
        check('AC-20: "none published (Acme)" shows as plain text, the assessed entries as score rows',
              'none published (Acme)' in tile and tile.count('<span class="cs">') == 2
              and 'class="cv"' not in tile, tile)
        check('AC-18, AC-19: each assessed entry carries its own closed dropdown, after its vector, labeled in text',
              tile.count('<details class="why"><summary>Why assessed<span class="vh">, CVSS ') == 2
              and '<span class="vh">, CVSS 3.1 score</span>' in tile and '<span class="vh">, CVSS 4.0 score</span>' in tile
              and ' open' not in tile
              and tile.index('CVSS:3.1/') < tile.index('<details') < tile.index('CVSS:4.0/')
              < tile.rindex('<details') and tile.index('gadget library') > tile.index('CVSS:4.0/'), tile)
        check('AC-18: a dropdown cannot sit in a paragraph, so the CVSS line is a block when it carries one',
              '<div class="fline"><span class="fi fcv">' in tile and '<p class="fline"><span class="fi fcv">' not in tile,
              tile)
        check('the reasoning is escaped text: no tag, link or image from it reaches the page',
              '<img' not in tile and '&lt;img src=x onerror=alert(1)&gt;' in tile and 'href=' not in tile
              and '<a ' not in tile and 'javascript:alert(1)' in tile and '<code>AT:P</code>' in tile, tile)
        one = desk.render_md('# T\n\n| Fact | Detail |\n|:---|:---|\n| CVSS | 8.1 High, `%s` (Acme); 9.2 Critical, '
                             '`%s` (assessed) |\n| Assessed 4.0 reasoning | %s |\n' % (vec31, vec40, why40))
        one_tile = desk.facts('Confirmed', one[3], [('Report', '')], False, reasons=one[4] if len(one) > 4 else None)
        check('AC-18: the CNA entry has no dropdown; the assessed 4.0 has its own',
              one_tile.count('<details class="why">') == 1 and one_tile.index('(Acme)') < one_tile.index('CVSS:4.0/')
              < one_tile.index('<details'), one_tile)
        plain = desk.facts('Confirmed', '9.8 Critical, `CVSS:3.1/AV:N` (Acme)', [('Report', '')], False)
        check('AC-21: with no reasoning the line is byte for byte as before',
              desk.facts('Confirmed', '9.8 Critical, `CVSS:3.1/AV:N` (Acme)', [('Report', '')], False, reasons={})
              == plain and '<details' not in plain, plain)
        check('AC-22: the label names the reasoning among what Bugatu moves',
              'its assessed-score reasoning moved under each assessed score' in desk.shown_as('published', rp6[4],
                                                                                               rp6[3], kf),
              desk.shown_as('published', rp6[4], rp6[3], kf))
        # the PR B self-review: a reasoning no entry carries still shows, never under the CNA's
        # entry, and an unbalanced backtick leaves its tags escaped
        odd_why = desk.facts('Confirmed', '9.8 Critical per Acme, `CVSS:3.1/AV:N` (Acme)', [('Report', '')], False,
                             reasons={'4.0': 'Because `AT:P`.'})
        cna_why = desk.facts('Confirmed', '9.8 Critical, `CVSS:3.1/AV:N` (Acme)', [('Report', '')], False,
                             reasons={'3.1': 'x'})
        check('a reasoning no assessed entry carries shows labeled by version, never dropped or under the CNA',
              'Why assessed, CVSS 4.0' in odd_why and '<code>AT:P</code>' in odd_why and odd_why.count('<details') == 1
              and cna_why.index('(Acme)') < cna_why.index('Why assessed, CVSS 3.1'), odd_why + cna_why)
        check('an unbalanced backtick in the reasoning leaves its tags escaped',
              '<i>' not in desk.reason_html('a `b <i>c</i> d') and '&lt;i&gt;' in desk.reason_html('a `b <i>c</i> d'))
        check('AC-22: a report with no reasoning rows does not claim one moved',
              'reasoning' not in desk.shown_as('published', '9.8 Critical, `CVSS:3.1/AV:N` (Acme)', '', '| CVSS | x |'))
        ioc_md = ('# T\n\n## Indicators of Compromise\n\nEvery indicator below was seen post-exploitation.\n\n'
                  '| Indicator | Type | Source | Context |\n|:---|:---|:---|:---|\n'
                  '| `1[.]2[.]3[.]4` | ip | Acme | Address the implant called back to |\n'
                  '| `/tmp/x` | file | Acme | File the dropper wrote |\n\n'
                  '- Zeta: [published list, count not stated: ip](https://example.com/zeta.txt), more callback '
                  'addresses\n')
        ib = desk.report_parts(ioc_md)[3]
        check('AC-23: the Context column and the list under the table render, the list link working',
              '<th>Context</th>' in ib and '<td>File the dropper wrote</td>' in ib
              and '<a href="https://example.com/zeta.txt">published list, count not stated: ip</a>' in ib, ib)
        check('AC-23: the fold counts the indicators and names the published lists apart',
              'Show all 2 indicators and 1 published list<' in ib, ib[:400])
        # the PR B ui review: a fold of one list alone, the leftover dropdown inside the score grid,
        # an empty reasoning cell, and the IoC and dropdown CSS
        lone = desk.report_parts('# T\n\n## Indicators of Compromise\n\nEvery indicator below was seen '
                                 'post-exploitation.\n\n- Zeta: [published list, count not stated: ip]'
                                 '(https://example.com/zeta.txt), more callback addresses\n')[3]
        check('ui review: one list alone folds as "Show 1 published list"',
              '<summary>Show 1 published list</summary>' in lone, lone[:400])
        check('ui review: a leftover dropdown sits inside the score grid, under the cell',
              odd_why.startswith('<div class="facts"><div class="fline"><span class="fi fcv"><span class="fk">CVSS</span> '
                                 '<span class="cvs"><span class="cv">')
              and odd_why.index('<details') < odd_why.rindex('</span></span></div>'), odd_why)
        check('ui review: an empty reasoning cell does not claim a reasoning moved',
              not desk.REASONING_ROW.search('| Assessed 3.1 reasoning |  |\n'), desk.REASONING_ROW.pattern)
        css = desk.REPORT_CSS
        check('ui review: the Context column yields to the Indicator column, the list has bullets, the reasoning '
              'runs 60ch and the summary is as wide as its words',
              'table.ctx td:last-child{min-width:10em}' in css and 'ul.srcs{margin-top:10px;list-style:disc}' in css
              and 'max-width:60ch' in css and 'width:fit-content' in css and '.vh{' in css, css[:200])
    except Exception as exc:  # a missing parameter must read as a failure, not stop the suite
        check('the go-public step 2 cases ran to the end', False, '%s: %s' % (type(exc).__name__, exc))
    check('report page: a table with a header row keeps a row that opens with CVSS',
          '<td>CVSS</td>' in reportpages.page('CVE-2026-1001', pub['CVE-2026-1001'], pub_md.replace(
              '| 2026-10-02 | Patched |', '| CVSS | Rescored |'), issues))
    check('report page: a CVE no story has carried says so',
          'No Bugatu story has carried CVE-2026-1009 yet.' in reportpages.page(
              'CVE-2026-1009', pub['CVE-2026-1009'], pub_md, issues))
    try:
        issue.LOCAL = desk.Overlay(layer, base)
        out_on = os.path.join(tmp, 'pages-on')
        built_on = reportpages.write(out_on, pub, {'reports/CVE-2026-1001_Acme_assisted-report.md': pub_md,
                                                   'reports/CVE-2026-1009_Old_assisted-report.md': pub_md}.__getitem__,
                                     issues)
        check('report pages: issue.LOCAL is put back after writing', isinstance(issue.LOCAL, desk.Overlay))
    finally:
        issue.LOCAL = None
    on_page = io.open(os.path.join(out_on, 'reports', 'CVE-2026-1001.html'), encoding='utf-8').read()
    check('report pages: the same page with the private layer on as off', on_page == rp and sorted(built_on) == [
        'CVE-2026-1001', 'CVE-2026-1009'], sorted(built_on))
    rindex = io.open(os.path.join(out_on, 'reports', 'index.html'), encoding='utf-8').read()
    check('report pages: the index lists every published report, newest first, linking each page',
          rindex.index('CVE-2026-1001') < rindex.index('CVE-2026-1009') and 'href="CVE-2026-1001.html"' in rindex
          and 'AcmeShell upload flaw' in rindex and 'LOCAL ONLY' not in rindex)
    check('report pages: the index chips each Exploitation Status as the other pages do, from the report\'s own '
          'line, not the README index\'s bare word (2026-11-12)',
          '<td><span class="gw g-confirmed">Confirmed</span></td><td><span class="zd">No</span></td>' in rindex,
          rindex[-1500:])
    check('report pages: the reports handed back to the cards and panel carry the report\'s own rating line',
          built_on['CVE-2026-1001']['status'] == 'Confirmed' and built_on['CVE-2026-1001']['zero_day'] == 'No',
          built_on.get('CVE-2026-1001'))
    write(os.path.join(out_on, 'reports', 'CVE-2026-0001.html'), 'a report no longer published')
    rlogs = []
    built_some = reportpages.write(out_on, pub, {'reports/CVE-2026-1001_Acme_assisted-report.md': pub_md}.__getitem__,
                                   issues, log=rlogs.append)
    check('report pages: a copy git cannot give is logged and left out, its page and any page no longer published '
          'removed', sorted(built_some) == ['CVE-2026-1001'] and any('CVE-2026-1009' in m for m in rlogs)
          and sorted(os.listdir(os.path.join(out_on, 'reports'))) == ['CVE-2026-1001.html', 'index.html'],
          (sorted(built_some), rlogs, os.listdir(os.path.join(out_on, 'reports'))))

    check('cards: the masthead still carries the LOCAL ONLY desk link with its count',
          'class="desk-link"' in daily_on and '<span class="lock">LOCAL ONLY</span>Your desk <span class="dn">2</span>'
          in daily_on)
    onfile_page = desk.desk_page(layer)
    check('desk: How this page works carries the AI-drafted note and that lane and grade are never reconciled',
          'AI-drafted' in onfile_page.split('How this page works')[1] and 'never reconciled' in onfile_page)
    check('desk: Research on file keeps what the card box showed: grade, report date and link, and the story',
          '<tr id="f-CVE-2026-1001">' in onfile_page and '<span class="zk">Zero-Day</span>' in onfile_page
          and 'href="reports/CVE-2026-1001.html">Oct 28</a>' in onfile_page)
    row_1001 = onfile_page.split('<tr id="f-CVE-2026-1001">')[1].split('</tr>')[0]
    check('desk: Research on file chips the grade and gives its Zero-Day beside it (2026-11-12)',
          '<td class="nw"><span class="gw g-suspected">Suspected</span> <span class="zdp"><span class="zk">Zero-Day</span> '
          '<span class="zd">No</span></span></td>' in row_1001,
          row_1001)
    behind_sec = onfile_page.split('<tbody id="desk-behind"')[1].split('</tbody>')[0]
    check('desk: Research behind the coverage chips a rating with more after its grade by its grade, not as plain '
          'text (2026-11-12: the live desk showed \'Confirmed; not a zero-day\' in a gray chip)',
          'class="gw g-' in behind_sec and 'class="gw">' not in behind_sec.replace('class="gw">not read', ''),
          behind_sec[:1500])
    check('desk: Research on file gives the report date and the report status their own columns',
          '<th>Report date</th><th>Report status</th>' in onfile_page
          and 'Oct 28</a></td><td>' in row_1001 and row_1001.count('<td') == 7, row_1001)

    # --- reports older than their research ---------------------------------------------
    check('stale: a report dated before its research capture is older than its research',
          research.stale(rs['CVE-2026-1003']) and not research.stale(rs['CVE-2026-1001']))
    check('stale: research and report on the same day count as current, and no report is never stale',
          not research.stale({'captured': '2026-10-28', 'report': {'date': '2026-10-28'}})
          and not research.stale(rs['CVE-2026-1002']))
    check('stale: the report\'s sources-captured line is not the yardstick (research a day after its captures)',
          not research.stale({'captured': '2026-09-21', 'report': {'date': '2026-09-21', 'captured': '2026-09-20'}}))
    note = desk.report_note(rs['CVE-2026-1003'])
    pub_note = desk.report_note(dict(rs['CVE-2026-1003'], report=dict(rs['CVE-2026-1003']['report'], published=True)))
    check('stale: the desk note says older than its research, and that a published copy is already behind',
          'older than its research' in note and 'cve-reports' not in note
          and 'older than its research, and published to the cve-reports repo, so that copy is already behind' in pub_note,
          (note, pub_note))
    banner = desk.stale_banner(layer, base)
    check('stale: the desk banner names the product and CVE and links its Research on file row',
          '1 report is older than its research' in banner and '<a href="#f-CVE-2026-1003">Old Box CVE-2026-1003</a>'
          in banner and 'CVE-2026-1001' not in banner, banner)
    check('stale: no banner when no report is older than its research',
          desk.stale_banner(type('L', (), {'research': {'CVE-2026-1001': rs['CVE-2026-1001']}})(), base) == '')
    dpage = desk.desk_page(layer)
    check('stale: the desk carries the banner and marks the row in Research on file',
          'stale-banner' in dpage and '<tr id="f-CVE-2026-1003">' in dpage
          and dpage.count('<span class="stale">older than its research</span>') == 1)

    # --- the priority test section (shadow marker, desk only) ------------------------------
    check('priority test: an issue saved with no marker says so',
          'The newest issue has no priority marker.' in dpage and 'id="desk-priority"' in dpage)
    marked = dict(issues['2026-10-31'], priority={
        'shadow': True, 'profile': 'US enterprise (example)', 'counts': {
            'Investigate today': 0, 'Watch for change': 2, 'Read only': 2},
        'scorecard': {'counts': {'Investigate today': 1, 'Watch for change': 1, 'Read only': 2}, 'differ': 1,
                      'lookups': {'cves': 3, 'plugins': 1, 'errors': 0}},
        'stories': [
            {'id': 'quiet', 'title': 'Quiet story', 'outcome': 'Read only', 'reasons': [],
             'v2': {'outcome': 'Read only', 'reasons': [], 'lines': {}}},
            {'id': 'watch', 'title': 'Watched story', 'outcome': 'Watch for change', 'reasons': ['Scanning reported.'],
             'v2': {'outcome': 'Watch for change', 'reasons': ['Scanning reported.'], 'lines': {'CVE-2026-7001': []}}},
            {'id': 'nofix', 'title': 'CryptoPayment Gateway <flaw>', 'outcome': 'Watch for change',
             'reasons': ['Reported as exploited by The Hacker News.'],
             'v2': {'outcome': 'Investigate today',
                    'reasons': ['Attacked, and no fix will come: removing or isolating the product is the remedy.'],
                    'lines': {'CVE-2026-81648': ['No fix will come: WordPress.org closed the plugin on Aug 28.']}}}],
        'items': [{'title': 'Lone item', 'link': 'https://example.test/x', 'source': 'Feed',
                   'outcome': 'Watch for change', 'reasons': ['Scanning reported.']},
                  {'title': 'Quiet item', 'link': 'https://example.test/q', 'source': 'Feed',
                   'outcome': 'Read only', 'reasons': []}]})
    pl = research.Layer(aa, STORIES, dict(issues, **{'2026-11-04': marked}), KINDS, os.path.join(tmp, 'digests'))
    ppage = desk.desk_page(pl)
    sec = ppage[ppage.index('id="desk-priority"'):ppage.index('id="desk-candidates"')]
    check('priority test: the section comes first and is in the contents list',
          ppage.index('id="desk-priority"') < ppage.index('id="desk-candidates"')
          and '<a href="#desk-priority">Priority test, shadow mode <span class="n">2</span></a>' in ppage)
    check('priority test: both versions are counted, with the lookups',
          'Version 1: 0 investigate today, 2 watch for change, 2 read only.' in sec
          and '1 story differs from version 1' in sec and '3 CVE records, 1 plugin, 0 errors' in sec, sec[:900])
    check('priority test: the story whose versions differ comes first, flagged, with version 2 reasons',
          sec.index('CryptoPayment') < sec.index('Watched story') and sec.count('Versions differ') == 1
          and 'no fix will come' in sec)
    check('priority test: titles are escaped', '&lt;flaw&gt;' in sec and '<flaw>' not in sec)
    check('priority test: scorecard rows sit in a closed details per CVE',
          '<span class="mono">CVE-2026-81648</span> scorecard rows' in sec and 'closed the plugin on Aug 28' in sec)
    check('priority test: Read only in both versions is counted, not listed',
          'Quiet story' not in sec and 'Quiet item' not in sec
          and '1 story and 1 item not linked to a story read only in both versions' in sec)
    check('priority test: unlinked items reaching Watch are listed apart', 'Lone item' in sec and '1 item not linked' in sec)
    broken = research.Layer(aa, STORIES, {'2026-11-04': dict(marked, priority={'error': 'KeyError: x'})}, KINDS,
                            os.path.join(tmp, 'digests'))
    check('priority test: a failed marker is reported, not hidden',
          'The marker failed on this issue: KeyError: x' in desk.desk_page(broken))
    off = research.Layer(aa, STORIES, {'2026-11-04': dict(marked, priority=dict(marked['priority'], scorecard={'off': True}))},
                         KINDS, os.path.join(tmp, 'digests'))
    check('priority test: an issue with lookups off says version 2 was off',
          'Version 2 was off for this issue' in desk.desk_page(off))
    check('priority test: the public daily page shows none of it',
          'desk-priority' not in issue.render_daily(marked) and 'Versions differ' not in issue.render_daily(marked))

    # --- the weekly page ------------------------------------------------------------------
    try:
        issue.LOCAL = desk.Overlay(layer, base)
        wk = issue.render_weekly(issue.build_weekly(issues, '2026-10-31'))
    finally:
        issue.LOCAL = None
    acme = wk.split('id="w-cve-2026-1001"')[1].split('</article>')[0]
    check('weekly: a card whose CVE has a report gets the same report chip and status line as the daily card, and '
          'nothing else of the layer',
          acme.count('class="chip mono rep-id"') == 1 and 'reports/CVE-2026-1001.html"' in acme
          and '<span class="rtag">Report</span>' in acme and 'class="rep-status' in acme
          and 'rep-box' not in wk and 'Behind the coverage' not in acme and 'LOCAL ONLY' not in acme, acme[:600])
    waside = wk.split('<aside>')[1].split('</aside>')[0]
    check('weekly: Recent reports sits above Added to CISA KEV this week',
          'Recent reports' in waside and waside.index('Recent reports') < waside.index('Added to CISA KEV'), waside[:600])
    check('weekly: the masthead still carries the desk link', 'class="desk-link"' in wk)

    # --- report Markdown ----------------------------------------------------------------
    title, head, secs, cvss, _ = desk.render_md(rs['CVE-2026-1001']['report']['text'])
    body = ''.join(''.join(c) for _, _, c in secs)
    check('report: title, bottom line and sections', title.startswith('CVE-2026-1001') and 'blockquote' in ''.join(head)
          and [n for _, n, _ in secs] == ['Root Cause', 'In the Wild Reports', 'Timeline of Events', 'Sources']
          and 'Report date' not in body and '&lt;!--' not in body
          and cvss == '')
    _, fhead, fsecs, fcvss, _ = desk.render_md(rs['CVE-2026-1003']['report']['text'])
    kf = dict((n, ''.join(c)) for _, n, c in fsecs).get('Key Facts', '')
    check('report: the CVSS row comes out of a Key Facts section at the foot, the other rows stay',
          fcvss.startswith('9.8 Critical, `CVSS:3.1/') and '<td>CVSS</td>' not in kf
          and desk.count_rows([kf]) == 2, (fcvss, kf))
    check('report: link text with a code span renders as one link',
          '<a href="https://vendor.example.test/advisory">the <code>parse()</code> helper</a>' in body, body[:400])
    check('report: only http(s) links become links; a javascript: one stays escaped text',
          'href="javascript' not in body and 'a bad link' in body)
    _, _, vsecs, _, _ = desk.render_md('# CVE-2026-1009: t\n\n## Vendor Workarounds\n\n'
                                    '- **[Acme](https://acme.example.test/a)** lists these under its heading "W":\n'
                                    '  - "Turn it off."\n    - "Restart after."\n    - "Test first."\n'
                                    '  - "Block the port."\n- **[Beta](https://beta.example.test/b)** gives this:\n'
                                    '  - "Update."\n')
    vw = ''.join(''.join(c) for _, _, c in vsecs)
    check('report: Vendor Workarounds nests two levels, each line under the bullet it belongs to',
          vw == '<ul class="srcs"><li><a href="https://acme.example.test/a"><strong>Acme</strong></a> lists these '
                'under its heading "W":<ul><li>"Turn it off."<ul><li>"Restart after."</li><li>"Test first."</li></ul>'
                '</li><li>"Block the port."</li></ul></li><li><a href="https://beta.example.test/b"><strong>Beta'
                '</strong></a> gives this:<ul><li>"Update."</li></ul></li></ul>', vw)
    check('report: Vendor Workarounds shows its bullets at every level, as the section is a bulleted list',
          '#s-vendor-workarounds ul{list-style:disc}' in desk.REPORT_CSS
          and '#s-vendor-workarounds ul ul{list-style:circle}' in desk.REPORT_CSS
          and '#s-vendor-workarounds ul ul ul{list-style:square}' in desk.REPORT_CSS)
    check('report: the table renders with its header and two rows',
          '<th>Date</th>' in body and desk.count_rows(secs[2][2]) == 2)
    _, toc, _, rbody, _, _ = desk.report_parts(rs['CVE-2026-1001']['report']['text'])
    check('report: the In the Wild subheadings follow their section in the contents list, indented, and link to '
          'their own anchors',
          '<li><a href="#s-in-the-wild-reports">In the Wild Reports</a></li>'
          '<li class="sub"><a href="#s-in-the-wild-reports--exploitation-reported-on-real-systems">Exploitation '
          'reported on real systems</a></li>'
          '<li class="sub"><a href="#s-in-the-wild-reports--attempts-not-shown-to-succeed">Attempts not shown to '
          'succeed</a></li><li><a href="#s-timeline-of-events">' in toc
          and '<h3 id="s-in-the-wild-reports--attempts-not-shown-to-succeed">' in rbody, toc)
    # since 2026-11-10 the rating line is the summary's first bullet, and the report is the
    # title, then the summary; In the Wild group members each open a paragraph
    exec_md = ('# CVE-2026-1001: Acme Gateway flaw\n\n'
               '## Executive Summary\n\n- **Exploitation Status:** Reported\n'
               '  - Firewalls were rooted.\n- **Zero-Day:** No\n- **What it is:** A flaw.\n- **Who is exposed:** Everyone.\n'
               '- **Does the fix end it:** Nobody outside the vendor has checked the fix.\n  - A restart is needed.\n'
               '  - Old branches get no fix.\n\n'
               '## Root Cause\n\nText.\n\n## In the Wild Reports\n\n### Exploitation reported on real systems\n\n'
               'On Oct. 2, 2026, [Dream Research](https://dream.example.test/) reported observing exploitation '
               'activity, with [a link](https://x.example.test/) in it.\n\nDream wrote more, citing '
               '[a page](https://y.example.test/).\n\n### Attempts not shown to succeed\n\n'
               'From Oct. 3, 2026, to Oct. 4, 2026, vendors observed exploitation attempts.\n\n'
               '[Contoso](https://contoso.example.test/) blocked 10 requests.\n\n'
               '[Fabrikam](https://fabrikam.example.test/) saw scans.\n\n'
               '## Fix and Its Gaps\n\nNobody outside the vendor has checked the fix, and a restart is needed.\n\n'
               '## Timeline of Events\n\n| Date | Event |\n|---|---|\n'
               '| 2026-10-01 | Disclosed |\n| **2026-10-02, 18:14 UTC** | **First Reported exploitation.** '
               'A firewall is rooted (Dream Research). |\n')
    _, etoc, ehead, ebody, _, _ = desk.report_parts(exec_md)
    check('report: an Executive Summary is the first entry of the contents list, its rating bullet first with the '
          'rating word chipped and the evidence nested under it, and its sub-bullets nest under their job',
          etoc.startswith('<li><a href="#s-executive-summary">Executive Summary</a></li>')
          and '<ul class="srcs"><li><strong>Exploitation Status:</strong> <span class="gw g-reported">Reported</span>'
          '<ul><li>Firewalls were rooted.</li></ul></li><li><strong>Zero-Day:</strong> No</li><li><strong>What it is:'
          '</strong>' in ebody
          and '<li><strong>Does the fix end it:</strong> Nobody outside the vendor has checked the fix.<ul><li>A restart is needed.</li>'
          '<li>Old branches get no fix.</li></ul></li></ul>' in ebody
          and not ehead.strip(), ebody[:900])
    check('report: In the Wild paragraphs that open on their source are marked for a bold source, a continuation '
          'and a group\'s opener are not, and each subheading counts the sources under it (2026-11-10)',
          ebody.count('<p class="src">') == 3 and '<p>Dream wrote more' in ebody and '<p>From Oct. 3' in ebody
          and '>Exploitation reported on real systems<span class="n">1 source</span></h3>' in ebody
          and '>Attempts not shown to succeed<span class="n">2 sources</span></h3>' in ebody
          and '.rep-body p.src>a:first-of-type{font-weight:700}' in desk.REPORT_CSS
          and '<li class="sub"><a href="#s-in-the-wild-reports--attempts-not-shown-to-succeed">Attempts not shown to '
          'succeed</a></li>' in etoc, ebody[:2500])
    check('report: the Fix and Its Gaps section renders in its place in the contents list',
          etoc.index('In the Wild Reports') < etoc.index('Fix and Its Gaps') < etoc.index('Timeline of Events'), etoc)
    # report skill 2026-11-19.2: the rating bullet is no longer first, the Zero-Day answer is its
    # first, labeled sub-bullet, and the fix section is Patch Availability
    lay_md = ('# CVE-2026-1001: Acme Gateway flaw\n\n'
              '## Executive Summary\n\n- **What it is:** A flaw.\n- **Impact:** Root.\n- **Exposure:** Everyone.\n'
              '- **Patch Availability:** Yes, from Acme.\n- **Exploitation Status:** Reported\n'
              '  - **Zero-Day:** No\n  - Firewalls were rooted.\n- **Vulnerable versions:** Acme Gateway before 4.2.1\n\n'
              '## Root Cause\n\nText.\n\n## Patch Availability\n\nA lab retested the fixed build.\n\n'
              '## Timeline of Events\n\n| Date | Event |\n|:---|:---|\n| 2026-10-01 | Disclosed |\n')
    _, ltoc, lhead, lbody, _, _ = desk.report_parts(lay_md)
    check('report: a 2026-11-19.2 summary chips the rating on its bullet wherever it sits, nests the Zero-Day '
          'answer under it, and lists Patch Availability in the contents',
          '<li><strong>Exploitation Status:</strong> <span class="gw g-reported">Reported</span>'
          '<ul><li><strong>Zero-Day:</strong> No</li><li>Firewalls were rooted.</li></ul></li>' in lbody
          and lbody.index('What it is') < lbody.index('Exploitation Status') < lbody.index('Vulnerable versions')
          and desk.inline_status(lay_md) and research.ZERO_DAY_BULLET.search(lay_md).group(1).strip() == 'No'
          and 'Patch Availability' in ltoc and not lhead.strip(), lbody[:900])
    new_pub = reportpages.page('CVE-2026-1001', dict(pub['CVE-2026-1001'], status='Reported'), exec_md, issues)
    nfacts = new_pub.split('<div class="facts">')[1].split('</div>')[0]
    check('report page: a report whose summary carries the rating leaves it out of the line under the title, which '
          'opens on the report date (the analyst, 2026-11-10: the two did the same job)',
          'Exploitation Status' not in nfacts and nfacts.startswith('<p class="fline"><span class="fi"><span class="fk">'
          'Report</span>') and '<span class="gw g-reported">Reported</span><ul>' in new_pub
          and 'Zero-Day' not in nfacts
          and 'Shown as published, with a source count added beside each In the Wild subheading; Bugatu changes '
          'nothing else in it.' in new_pub, nfacts)
    check('report label: three changes read as a list with commas and one "and", so "left out" names only the '
          'header row (UI review, 2026-11-19)',
          desk.shown_as('published', '9.8', '<span class="n">2</span>', '| Fact | Detail |\n|:---|:---|\n')
          == 'Shown as published, with its CVSS row moved to the top, a source count added beside each In the Wild '
             'subheading and its Key Facts header row left out; Bugatu changes nothing else in it.',
          desk.shown_as('published', '9.8', '<span class="n">2</span>', '| Fact | Detail |\n|:---|:---|\n'))
    four = desk.shown_as('published', '9.8', '<span class="n">2</span>',
                         '| Fact | Detail |\n|:---|:---|\n\n## About this report\n')
    check('report label: four changes keep one final "and" and no serial comma',
          four == 'Shown as published, with its CVSS row moved to the top, a source count added beside each In the '
                  'Wild subheading, its Key Facts header row left out and its provenance footer left out; Bugatu '
                  'changes nothing else in it.', four)
    check('report label: an empty first cell in a label and value table stays a plain cell, not an empty row header',
          '<tr><td></td><td>x</td></tr>' in desk.report_parts('# T\n\n## Key Facts\n\n| | |\n|---|---|\n|  | x |\n')[3],
          desk.report_parts('# T\n\n## Key Facts\n\n| | |\n|---|---|\n|  | x |\n')[3])
    one_para = exec_md.replace('exploitation attempts.\n\n[Contoso]', 'exploitation attempts. [Contoso]').replace(
        'requests.\n\n[Fabrikam]', 'requests. [Fabrikam]')
    _, _, _, obody, _, _ = desk.report_parts(one_para)
    check('report: a subheading holding a group written as one paragraph (reports before 2026-11-10) gets no count, '
          'since the paragraph count would miss its members; the other subheading keeps its count',
          '>Attempts not shown to succeed</h3>' in obody
          and '>Exploitation reported on real systems<span class="n">1 source</span></h3>' in obody, obody[:2500])
    zd = reportpages.page('CVE-2026-1001', pub['CVE-2026-1001'],
                          report_md('Confirmed', '2026-10-29', '2026-10-28'), issues)
    check('report page: an older report\'s status comes from its own rating line, not from the index column that '
          'holds the rating alone, and its zero-day answer is a Zero-Day item of its own (2026-11-12)',
          '<span class="fk">Exploitation Status</span> <span class="gw g-confirmed">Confirmed</span></span>'
          '<span class="fi"><span class="fk">Zero-Day</span> <span class="zd">No</span></span>' in zd
          and 'not a zero-day' not in zd.split('class="facts"')[1].split('</div>')[0], zd[:3000])
    zy = desk.facts('Confirmed', '', [], True, 'Yes, exploited from Oct. 3, 2026, before its fix on Oct. 4, 2026')
    check('report page: a zero-day\'s Zero-Day item is Yes in bold with its dates',
          '<span class="fk">Zero-Day</span> <span class="zd"><span class="zy">Yes</span>, exploited from Oct. 3, 2026, '
          'before its fix on Oct. 4, 2026</span>' in zy, zy)
    index_html = reportpages.index_page({'CVE-2026-1001': dict(pub['CVE-2026-1001'], status='Confirmed', zero_day='No'),
                                         'CVE-2026-1009': dict(pub['CVE-2026-1009'], zero_day='')}, issues)
    check('reports index: Zero-Day is a column of its own, No for a stated answer, not stated where the line gives '
          'none (2026-11-12)',
          '<th>Exploitation Status</th><th>Zero-Day</th><th>Report date</th>' in index_html
          and '<td><span class="gw g-confirmed">Confirmed</span></td><td><span class="zd">No</span></td>' in index_html
          and '<td><span class="gw g-no-known">No Known</span></td><td><span class="meta">not stated</span></td>'
          in index_html, index_html[-1500:])
    check('reports index: reports the analyst has not read keep "not reviewed" on the index (2026-12-02)',
          'research for working use and not reviewed. Each is shown as published.' in index_html
          and 'reviewed by the analyst' not in index_html, index_html[:1500])
    all_read = reportpages.index_page({'CVE-2026-1001': dict(pub['CVE-2026-1001'], reviewed=True),
                                       'CVE-2026-1009': dict(pub['CVE-2026-1009'], reviewed=True)}, issues)
    check('reports index: says reviewed by the analyst only when every listed report was read',
          'research and reviewed by the analyst. Each is shown as published.' in all_read
          and 'not reviewed' not in all_read and 'working use' not in all_read, all_read[:1500])
    one_unread = reportpages.index_page({'CVE-2026-1001': dict(pub['CVE-2026-1001'], reviewed=True),
                                         'CVE-2026-1009': dict(pub['CVE-2026-1009'], reviewed=False)}, issues)
    check('reports index: one unread report puts the whole index back to "not reviewed"',
          'for working use and not reviewed' in one_unread and 'reviewed by the analyst' not in one_unread)
    check('report: the Executive Summary shows its bullet markers, which the panel style hides on every other list '
          '(the analyst, 2026-11-10: "wasn\'t bulleted")',
          '#s-executive-summary ul,#s-sources ul.srcs{list-style:disc}' in desk.REPORT_CSS
          and '#s-executive-summary ul ul{list-style:circle}' in desk.REPORT_CSS)
    check('report: the Sources list shows its bullet markers too (the analyst, 2026-11-10)',
          '#s-sources ul.srcs{list-style:disc}' in desk.REPORT_CSS.replace('#s-executive-summary ul,', ''))
    check('report: each rating word gets its grade\'s chip color, and other text the plain chip (2026-11-10)',
          desk.grade_chip('Confirmed') == '<span class="gw g-confirmed">Confirmed</span>'
          and desk.grade_chip('Reported') == '<span class="gw g-reported">Reported</span>'
          and desk.grade_chip('Suspected') == '<span class="gw g-suspected">Suspected</span>'
          and desk.grade_chip('No Known') == '<span class="gw g-no-known">No Known</span>'
          and desk.grade_chip('not read') == '<span class="gw">not read</span>'
          and all('.gw.%s{' % c in issue.CSS for c in ('g-confirmed', 'g-reported', 'g-suspected', 'g-no-known')))
    check('status chip: one helper for every page, the grade chipped and any other text muted beside it (2026-11-12)',
          issue.status_chip('Confirmed') == '<span class="gw g-confirmed">Confirmed</span>'
          and issue.status_chip('No Known') == '<span class="gw g-no-known">No Known</span>'
          and issue.status_chip('Reported, two vendors') == '<span class="gw g-reported">Reported</span> <span class="by">'
          'two vendors</span>'
          and issue.status_chip('not stated') == '<span class="meta">not stated</span>'
          and issue.status_chip('Confirmedish') == '<span class="meta">Confirmedish</span>'
          and desk.grade_chip is issue.grade_chip and '.gw' not in desk.REPORT_CSS)
    check('zero-day: the report\'s Zero-Day answer is No muted or Yes in bold, dates only when asked, nothing with '
          'no answer, which is not No (2026-11-12)',
          issue.zero_day('No') == '<span class="zd">No</span>'
          and issue.zero_day('Yes, exploited before its fix on Sept. 15, 2026')
          == '<span class="zd"><span class="zy">Yes</span></span>'
          and issue.zero_day('Yes, exploited before its fix on Sept. 15, 2026', full=True)
          == '<span class="zd"><span class="zy">Yes</span>, exploited before its fix on Sept. 15, 2026</span>'
          and issue.zero_day('') == '' and issue.zero_day(None) == '' and issue.zero_day('not stated') == ''
          and issue.zero_day_pair('No')
          == ' <span class="zdp"><span class="zk">Zero-Day</span> <span class="zd">No</span></span>'
          and issue.zero_day_pair('') == ''
          and '.zd{color:var(--muted)}.zd .zy{color:var(--ink);font-weight:700}' in issue.CSS
          and '.rs-date' not in issue.CSS)
    check('grade chips: Reported is a solid orange step between Confirmed and the pale Suspected, readable without '
          'hue (2026-11-12, the analyst is partly color blind)',
          '.gw.g-reported{background:var(--rep-fill);color:var(--rep-ink);border-color:var(--rep-line)}' in issue.CSS
          and '--rep-fill:#EFA67A;--rep-ink:#3B1600;--rep-line:#C9682F' in issue.CSS
          and '--rep-fill:#B08166;--rep-ink:#18202A;--rep-line:#B08166' in issue.CSS
          and '.gw.g-suspected{background:var(--probing-bg);color:var(--probing);border-color:var(--probing)}' in issue.CSS)
    old_foot = ('# CVE-2026-1009: Old flaw\n\n## Root Cause\n\nA flaw.\n\n## Sources\n\n- [Vendor](https://v.example.test/)'
                '\n\n## About this report\n\n**Report date:** 2026-10-01  \n**Research:** x.md, sources captured 2026-10-01\n')
    _, otoc, _, obody, ocvss, _ = desk.report_parts(old_foot)
    check('report: an older report\'s visible provenance footer is left out of the page and its contents, and the '
          'label says so; a hidden footer goes unmentioned (the analyst, 2026-11-10)',
          'About this report' not in obody and 'About this report' not in otoc and 'Report date' not in obody
          and desk.shown_as('published', ocvss, obody, old_foot)
          == 'Shown as published, with its provenance footer left out; Bugatu changes nothing else in it.'
          and desk.shown_as('published', '', '', rs['CVE-2026-1001']['report']['text'])
          == 'Shown as published; Bugatu changes nothing in it.', (otoc, obody))
    check('report: a Timeline milestone row is tinted, still counts as a row, and the fold says how many are marked',
          ebody.count('<tr class="mile">') == 1 and 'Show all 2 events (1 milestone marked)' in ebody
          and '<tr><td>2026-10-01</td>' in ebody, ebody[-900:])

    # --- the desk files -------------------------------------------------------------------
    os.makedirs(os.path.join(aa, 'desk', 'reports'), exist_ok=True)
    write(os.path.join(aa, 'desk', 'reports', 'CVE-2026-0000.html'), 'stale')
    path = desk.write(layer)
    deskhtml = io.open(path, encoding='utf-8').read()
    check('desk: written into the analysis folder, with a .gitignore that ignores the whole folder',
          path == os.path.join(aa, 'desk', 'index.html')
          and io.open(os.path.join(aa, 'desk', '.gitignore'), encoding='utf-8').read().strip().endswith('*'))
    check('desk: report pages for each report, and a page for a report that no longer exists removed',
          sorted(os.listdir(os.path.join(aa, 'desk', 'reports'))) == ['CVE-2026-1001.html', 'CVE-2026-1003.html'])
    check('desk: desk mode on the body, the active desk link and the three sections',
          '<body class="in-desk">' in deskhtml and 'aria-current="page"><span class="lock">LOCAL ONLY</span>Your desk' in deskhtml
          and all(x in deskhtml for x in ('id="desk-behind"', 'id="desk-candidates"', 'id="desk-onfile"')), deskhtml[:300])
    check('desk: the update request rides on the checkbox, escaped', 'data-kind="update" data-text="Update the research on '
          'Acme Gateway CVE-2026-1001' in deskhtml and '&#x27;' not in deskhtml.split('data-text="')[1].split('"')[0][:5])
    check('desk: the issue.LOCAL hook is put back after writing', issue.LOCAL is None)
    rep = io.open(os.path.join(aa, 'desk', 'reports', 'CVE-2026-1001.html'), encoding='utf-8').read()
    check('desk report page: keeps "for working use and not reviewed", unlike the public pages (2026-12-02)',
          'research for working use and not reviewed.' in rep and 'reviewed by the analyst' not in rep, rep[:1500])
    check('report page: LOCAL ONLY, AI-drafted label, folded timeline and the items since the research',
          'LOCAL ONLY' in rep and 'AI-drafted' in rep and 'Show all 2 events' in rep and 'Attackers hit Acme gateways' in rep
          and '<body class="in-desk">' not in rep)
    desk1 = rep.split('<div class="facts">')[1].split('</div>')[0]
    check('report page: on the desk, the line under the title adds the research capture date, and a report with no '
          'CVSS row gets no CVSS',
          '<span class="fk">Report</span> Oct 28</span><span class="fi"><span class="fk">Research captured</span> '
          'Oct 27</span>' in desk1
          and '>CVSS<' not in desk1 and 'Shown as written; Bugatu changes nothing in it.' in rep, desk1)
    check('report page: on the desk, a rating line with a zero-day answer keeps the grade in the chip and gives the '
          'answer its own Zero-Day item', desk1.startswith(
              '<p class="fline"><span class="fi"><span class="fk">Exploitation Status</span> '
              '<span class="gw g-suspected">Suspected</span></span><span class="fi"><span class="fk">Zero-Day</span> '
              '<span class="zd">No</span></span>'),
          desk1)
    rep3 = io.open(os.path.join(aa, 'desk', 'reports', 'CVE-2026-1003.html'), encoding='utf-8').read()
    desk3 = rep3.split('<div class="facts">')[1].split('</div>')[0]
    check('report page: on the desk too, the CVSS row moves from Key Facts to the facts block, on its own line under '
          'the dates with its vector beside it, and the label says so',
          '</span></p><p class="fline"><span class="fi fcv"><span class="fk">CVSS</span> <span class="cvs"><span class="cs">'
          '<strong>9.8 Critical</strong> <span class="by">(Acme)</span></span> <code class="vec">CVSS:3.1/<wbr>' in desk3
          and '<span class="fk">Research captured</span>' in desk3 and '<td>CVSS</td>' not in rep3
          and 'Shown as written, with its CVSS row moved to the top; Bugatu changes nothing else in it.' in rep3, desk3)

    # --- end to end through digest.write_issue ---------------------------------------------
    saved = (d.STATE, d.OUTDIR)
    try:
        d.STATE = os.path.join(tmp, 'state', 'seen.json')
        d.OUTDIR = os.path.join(tmp, 'digests')
        os.makedirs(d.OUTDIR, exist_ok=True)
        logs = []
        data = issue_for('2026-10-31', ['CVE-2026-2002'])
        os.environ[research.ENV] = aa
        d.write_issue(data, STORIES)
        page = io.open(os.path.join(d.OUTDIR, '2026-10-31.html'), encoding='utf-8').read()
        weekly = io.open(os.path.join(d.OUTDIR, 'weekly.html'), encoding='utf-8').read()
        savedjson = io.open(os.path.join(d.issues_dir(), '2026-10-31.json'), encoding='utf-8').read()
        check('on: the daily and weekly pages carry the desk link and no story-card box',
              'class="desk-link"' in page and 'class="desk-link"' in weekly
              and 'rep-box' not in page and 'rep-box' not in weekly)
        check('on: nothing of the layer is saved in the issue data', 'rep-box' not in savedjson
              and 'LOCAL ONLY' not in savedjson and 'desk' not in json.loads(savedjson))
        check('on: the daily run wrote the desk', os.path.exists(os.path.join(aa, 'desk', 'index.html')))
        check('on: issue.LOCAL is None again after the pages', issue.LOCAL is None)

        os.environ.pop(research.ENV)
        d.write_pages(data, STORIES, log=logs.append)
        plain = io.open(os.path.join(d.OUTDIR, '2026-10-31.html'), encoding='utf-8').read()
        wplain = io.open(os.path.join(d.OUTDIR, 'weekly.html'), encoding='utf-8').read()
        check('off: the same issue renders with no box, no desk link and none of the layer CSS',
              'rep-box' not in plain and 'desk-link' not in plain and 'LOCAL ONLY' not in plain and '--desk-band' not in plain)
        check('off: the weekly page too', 'rep-box' not in wplain and 'LOCAL ONLY' not in wplain)
        issue.LOCAL = None
        check('off: the page is exactly what issue.render_daily gives without the layer',
              plain == issue.render_daily(data, weekly_href=issue.week_page(data['date']), days=issue.week_nav(
                  data['date'], set(d.load_issues(data)[1]), current=data['date'])))

        real_load, real_text = published.load, published.report_text
        published.load = lambda repo, log=None: published.parse_index(index)
        published.report_text = lambda repo, p: (_ for _ in ()).throw(OSError('no such path')) if '1009' in p else pub_md
        try:
            d.write_pages(data, STORIES, log=logs.append)
        finally:
            published.load, published.report_text = real_load, real_text
        e2e = io.open(os.path.join(d.OUTDIR, '2026-10-31.html'), encoding='utf-8').read()
        check('end to end: write_pages writes the published report pages beside the issue pages and links them',
              os.path.exists(os.path.join(d.OUTDIR, 'reports', 'CVE-2026-1001.html'))
              and 'class="chip mono rep-id" href="reports/CVE-2026-1001.html"' in e2e
              and '<a href="reports/index.html">All published reports (1)</a>' in e2e, e2e[:300])
        check('end to end: a report whose page was not written is not linked anywhere',
              not os.path.exists(os.path.join(d.OUTDIR, 'reports', 'CVE-2026-1009.html'))
              and 'CVE-2026-1009' not in e2e and any('CVE-2026-1009' in m for m in logs), logs[-3:])
        check('end to end: issue.PUBLISHED is cleared after the pages', issue.PUBLISHED == {})

        os.environ[research.ENV] = aa
        real = research.load_layer
        research.load_layer = lambda *a, **k: (_ for _ in ()).throw(RuntimeError('broken sidecar'))
        try:
            d.write_pages(data, STORIES, log=logs.append)
        finally:
            research.load_layer = real
        broken = io.open(os.path.join(d.OUTDIR, '2026-10-31.html'), encoding='utf-8').read()
        check('failure: a broken layer is logged and the pages render without it',
              'desk-link' not in broken and any('broken sidecar' in m for m in logs), logs)

        d.save_stories(STORIES)
        out = []
        d.show_queue('CVE-2026-1001', urls=True, out=out.append)
        check('--leads --urls: only the research-team candidates, one URL per line', out == [CITED], out)
        out = []
        d.show_queue(None, out=out.append)
        check('--update-queue: the story and its reasons', out and out[0].startswith('Acme Gateway, captured 2026-10-27')
              and any('KEV' in line for line in out), out)
        out = []
        check('--leads: a CVE with no research is an error',
              d.show_queue('CVE-2026-4242', out=out.append) == 1 and out == [])
    finally:
        d.STATE, d.OUTDIR = saved
        os.environ.pop(research.ENV, None)
        issue.LOCAL = None
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print()
print('%d failed' % len(failures) if failures else 'all checks passed')
sys.exit(1 if failures else 0)
