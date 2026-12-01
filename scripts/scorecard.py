# -*- coding: utf-8 -*-
"""The priority scorecard: version 2 of the story priority marker, in shadow mode.

A readings table with no total: each CVE gets rows with closed values, and
a decision rule turns them, with version 1's readings, into the same three outcomes
priority.py uses. Version 1 stays the marker of record; this one is computed beside it
so the analyst can see what the new rows would change before choosing to keep them.

Pure functions only. The rows read facts lookups.py fetched before the issue was built
(the CVE record from cveawg.mitre.org, the WordPress.org plugin page) and saved in the
run's inputs, so a replay gives the same scorecard. Nothing here fetches.

Rows and where they come from:

  Validity         the CVE record: published, rejected (with the id that replaces it),
                   or disputed
  Support status   'No fix will come' on one hard signal (the record's
                   unsupported-when-assigned tag, or WordPress.org closed the plugin);
                   'Likely abandoned' on two or more soft ones (no update in two years,
                   'Tested up to' three or more major releases behind, a support forum
                   with many threads and almost none resolved). One soft signal is shown
                   as a fact and never labels the product abandoned.
  Hosted service   the record's exclusively-hosted-service tag: the provider fixes it
  Lineage          the record's description calls it an incomplete fix or a bypass, and
                   the CVE ids it names
  Old flaw         the id's year is two or more years before the record's publication
  Exploit ref      the record tags a reference as an exploit
  EO 14028         the product falls in one of NIST's 11 EO-critical categories, from a
                   curated map (critical_software.json)
  Targeting        earlier KEV entries for the same vendor and product (computed from
                   the whole catalog before the issue was built)
  CNA, age, SSVC   display only
"""
import io, json, re
from datetime import datetime, timezone

import priority

CVE_RE = re.compile(r'CVE-\d{4}-\d{4,}', re.I)
CVE_FULL = re.compile(r'^CVE-\d{4}-\d{4,}$', re.I)
SLUG_RE = re.compile(r'^[a-z0-9][a-z0-9-]{0,99}$')

# Words a CNA uses for a flaw left by an earlier fix. Recorded as a fact for the shadow
# review; the plan says to sample a month of records before tuning this list.
LINEAGE_RE = re.compile(
    r'\b(incomplete fix|incomplete patch|insufficient fix|incomplete remediation|patch bypass|'
    r'bypass of (?:the )?(?:fix|patch)|bypasses the (?:fix|patch)|fix for CVE-\d{4}-\d{4,} was incomplete|'
    r'due to an incomplete)\b', re.I)

ABANDON_DAYS = 730          # no update in two years (shared_definitions' 'No Updates')
TESTED_LAG = 3              # WordPress.org's yellow banner: not tested with the last 3 majors
FORUM_MIN_THREADS = 10      # 'dozens of open threads' needs enough threads to mean anything
FORUM_MAX_RESOLVED = 0.1
OLD_ID_YEARS = 2


# ------------------------------------------------------------------ CVE record

def _date(s):
    m = re.match(r'(\d{4}-\d{2}-\d{2})', s or '')
    return m.group(1) if m else ''


def wp_slug(cna):
    """The WordPress.org plugin slug a CVE record points at, or ''. From the plugin's
    own pages first (wordpress.org/plugins/<slug>, the plugins Trac browser or
    changeset), else the product name when the record says the collection is the
    WordPress.org plugin directory. Only a strict slug comes back, because it is put
    into an api.wordpress.org URL; no URL from the record is ever fetched."""
    pats = [r'wordpress\.org/plugins/([a-z0-9-]+)', r'plugins\.trac\.wordpress\.org/browser/([a-z0-9-]+)',
            r'plugins\.trac\.wordpress\.org/changeset/\d+/([a-z0-9-]+)', r'(?:%40|@)([a-z0-9-]+)']
    for ref in cna.get('references') or []:
        url = (ref.get('url') or '').lower()
        if 'wordpress.org' not in url:
            continue
        for p in pats:
            m = re.search(p, url)
            if m and SLUG_RE.match(m.group(1)) and m.group(1) not in ('tags', 'trunk', 'browse'):
                return m.group(1)
    for a in cna.get('affected') or []:
        if 'wordpress.org/plugins' in (a.get('collectionURL') or '').lower():
            s = (a.get('packageName') or '').lower() or re.sub(r'[^a-z0-9]+', '-', (a.get('product') or '').lower())
            s = s.strip('-')
            if SLUG_RE.match(s):
                return s
    return ''


def record_facts(rec):
    """The scorecard's facts from one CVE JSON 5.x record (cveawg.mitre.org)."""
    meta = rec.get('cveMetadata') or {}
    cont = rec.get('containers') or {}
    cna = cont.get('cna') or {}
    cid = (meta.get('cveId') or '').upper()
    out = {'state': meta.get('state', ''), 'assigner': meta.get('assignerShortName', ''),
           'reserved': _date(meta.get('dateReserved')), 'published': _date(meta.get('datePublished')),
           'tags': sorted(set(cna.get('tags') or [])), 'replaced_by': [], 'rejected_why': '',
           'lineage': None, 'exploit_ref': False, 'ssvc': None, 'wp_slug': '', 'affected': []}
    if out['state'] == 'REJECTED':
        text = ' '.join(r.get('value', '') for r in cna.get('rejectedReasons') or [])
        out['replaced_by'] = sorted({c.upper() for c in CVE_RE.findall(text)} - {cid})
        out['rejected_why'] = 'duplicate' if re.search(r'duplicate', text, re.I) else 'withdrawn'
        return out
    desc = ' '.join(x.get('value', '') for x in cna.get('descriptions') or [] if x.get('lang', 'en').startswith('en'))
    m = LINEAGE_RE.search(desc)
    if m:
        out['lineage'] = {'words': m.group(1).lower(),
                          'parents': sorted({c.upper() for c in CVE_RE.findall(desc)} - {cid})}
    refs = list(cna.get('references') or [])
    for a in cont.get('adp') or []:
        refs += a.get('references') or []
        for mt in a.get('metrics') or []:
            o = mt.get('other') or {}
            if o.get('type') == 'ssvc':
                opts = {}
                for d in (o.get('content') or {}).get('options') or []:
                    opts.update(d)
                out['ssvc'] = {'exploitation': opts.get('Exploitation', ''), 'automatable': opts.get('Automatable', ''),
                               'technical_impact': opts.get('Technical Impact', '')}
    out['exploit_ref'] = any('exploit' in (r.get('tags') or []) for r in refs)
    out['wp_slug'] = wp_slug(cna)
    out['affected'] = [[a.get('vendor', ''), a.get('product', '')] for a in cna.get('affected') or []][:5]
    return out


# ------------------------------------------------------------------ WordPress.org

def plugin_facts(info):
    """The fields the support row reads from a WordPress.org plugin_information answer.
    Kept raw (dates as given), so the age is worked out against the run's own date."""
    if info.get('closed') or info.get('error') == 'closed':
        return {'closed': True, 'closed_date': info.get('closed_date') or '', 'reason': info.get('reason') or '',
                'reason_text': info.get('reason_text') or ''}
    if info.get('error'):
        return {'missing': True}
    return {'closed': False, 'name': info.get('name', ''), 'last_updated': info.get('last_updated') or '',
            'tested': info.get('tested') or '', 'support_threads': info.get('support_threads') or 0,
            'support_threads_resolved': info.get('support_threads_resolved') or 0,
            'active_installs': info.get('active_installs') or 0}


def wp_major(v):
    """'7.1.4' as 71, '6.9' as 69: WordPress majors are X.Y with Y from 0 to 9."""
    m = re.match(r'(\d+)\.(\d)', v or '')
    return int(m.group(1)) * 10 + int(m.group(2)) if m else None


def _day(iso):
    return priority._day(iso)


def support_status(facts, plugin, wp_current, today):
    """(label, reasons). label is 'No fix will come', 'Likely abandoned' or ''."""
    hard, soft = [], []
    if 'unsupported-when-assigned' in (facts or {}).get('tags', []):
        hard.append('The CVE record says the affected product was no longer supported when the id was assigned.')
    if plugin and plugin.get('closed'):
        why = plugin.get('reason_text') or 'no reason given'
        hard.append('WordPress.org closed the plugin%s (%s); it gets no updates there.' % (
            ' on %s' % _day(plugin['closed_date']) if plugin.get('closed_date') else '', why))
    elif plugin and not plugin.get('missing'):
        lu = _date(plugin.get('last_updated'))
        if lu:
            age = (today - datetime.strptime(lu, '%Y-%m-%d').replace(tzinfo=timezone.utc)).days
            if age >= ABANDON_DAYS:
                soft.append('Last updated %s, %d years ago.' % (_day(lu), age // 365))
        cur, tested = wp_major(wp_current), wp_major(plugin.get('tested'))
        if cur and tested and cur - tested >= TESTED_LAG:
            soft.append('Tested up to WordPress %s; the current release is %s.' % (plugin['tested'], wp_current))
        n, r = plugin.get('support_threads') or 0, plugin.get('support_threads_resolved') or 0
        if n >= FORUM_MIN_THREADS and r <= n * FORUM_MAX_RESOLVED:
            soft.append('%d of %d recent support threads resolved.' % (r, n))
    if hard:
        return 'No fix will come', hard + soft
    if len(soft) >= 2:
        return 'Likely abandoned', soft
    return '', soft


# ------------------------------------------------------------------ EO 14028 map

def load_categories(path):
    """critical_software.json: {'categories': [{'label': ..., 'terms': [...]}]}. Same
    checks as a team profile, since the matcher is the profile's."""
    with io.open(path, encoding='utf-8') as f:
        c = json.load(f)
    cats = c.get('categories')
    if not isinstance(cats, list) or not cats:
        raise ValueError('critical software map %s: needs a non-empty "categories" list' % path)
    for n, r in enumerate(cats, 1):
        if not isinstance(r, dict) or not r.get('label') or not r.get('terms'):
            raise ValueError('critical software map %s: category %d needs a label and terms' % (path, n))
    return {'name': 'EO 14028 critical software', 'requirements': cats}


def eo_category(cmap, texts):
    """(category, term) or None, matched like the team profile: whole words, the story's
    title, its own headlines and its KEV vendor and product."""
    return priority.match(cmap, texts)


# ------------------------------------------------------------------ KEV history

def _norm(s):
    return re.sub(r'[^a-z0-9]+', ' ', (s or '').lower()).strip()


# Words that name a form of a product, not the product: KEV's 'Email Security Gateway
# (ESG) Appliance' and 'GS1900 Series Switches' are the record's 'Barracuda Email Security
# Gateway (ESG)' and 'GS1900-24E firmware'.
FORM_WORDS = frozenset('appliance appliances firmware series switch switches software device devices '
                       'multiple product products version versions'.split())


def _core(product, vendor=''):
    """A normalized product name's words without the vendor's words or FORM_WORDS, the
    last of two or more without a plural s: KEV's 'Quantum Security Gateways' is the
    record's 'Quantum Security Gateway' (shadow review, 2026-11-16). Only the last word,
    and never a one-word name: 'Teams' is not 'Team Foundation Server' (code review,
    2026-11-17)."""
    drop = set(vendor.split()) | FORM_WORDS
    ws = [w for w in product.split() if w not in drop]
    if len(ws) > 1 and len(ws[-1]) > 3 and ws[-1].endswith('s') and not ws[-1].endswith('ss'):
        ws[-1] = ws[-1][:-1]
    return set(ws)


# Company words a vendor's name may end in, which KEV and the CVE records use unevenly:
# the record's 'Apache Software Foundation' is KEV's 'Apache', and the record's
# 'checkpoint' is KEV's 'Check Point' (shadow review, 2026-11-16).
CORP_WORDS = frozenset('inc incorporated corp corporation ltd limited llc gmbh co company foundation software '
                       'technologies technology systems networks group plc ag sa'.split())


def _vendor_key(vendor):
    """A vendor's name for grouping KEV entries: normalized, trailing CORP_WORDS dropped
    (never the last word), spaces closed, so 'Check Point' and 'checkpoint' meet."""
    ws = _norm(vendor).split()
    while len(ws) > 1 and ws[-1] in CORP_WORDS:
        ws.pop()
    return ''.join(ws)


def same_product(kev_product, product, vendor='', kev_vendor=''):
    """KEV's product name equals the record's, or is a whole-word part of it: KEV's
    'Windows' covers a record's 'Windows 10 Version 1809'. Also when every word of KEV's
    name is a word of the record's once the vendors' names and FORM_WORDS are set aside:
    the shadow review of 2026-11-09 found Barracuda's 'Email Security Gateway (ESG)
    Appliance' and Zyxel's 'GS1900 Series Switches' missed that way. Names are _norm()'s.

    From the shadow review of 2026-11-16, where 5 of the week's 25 history lines were
    wrong: KEV's 'X and Y' is read as two products ('Windchill and FlexPLM', 'MongoDB and
    MongoDB Server'); a KEV name with no words of its own once the vendor and FORM_WORDS
    are set aside ('Multiple Products', or 'Microsoft' filed as Microsoft's product)
    names no product and matches only itself, where 'Microsoft' had matched Microsoft
    Paint as a word; and a KEV name that is the record's product plus a component
    ('Chromium V8', 'Chromium Mojo' for 'Chromium') is the same product, where Chrome's
    line had counted 6 of 65 entries. Words are _core()'s, so a plural s does not
    matter ('Quantum Security Gateways' is the record's 'Quantum Security Gateway')."""
    if not kev_product or not product:
        return False
    if kev_product == product:
        return True
    drop = '%s %s' % (vendor, kev_vendor)
    pc = _core(product, drop)
    for part in re.split(r' and ', kev_product):
        kc = _core(part, drop)
        if not kc:
            if part == product:
                return True
            continue
        # a component is named before 'for': KEV's 'Chrome for Android UI' is Chrome's,
        # not a part of Android, while 'Windows Ancillary Function Driver for WinSock'
        # is a part of Windows
        head = _core(part.split(' for ')[0], drop)
        if re.search(r'(?<!\w)%s(?!\w)' % re.escape(part), product) or kc <= pc or (pc and pc <= head):
            return True
    return False


def kev_history(cves, catalog, records=None):
    """Per CVE: earlier KEV entries for the same vendor and product, and ransomware use
    among them. A CVE in KEV is placed by its own listing date and names; one not in
    KEV uses its CVE record's affected vendor and product, counted to today. Needs the
    whole catalog, so the run computes it before the issue is built and saves the
    result, not the catalog, in its inputs.

    Two names KEV files differently from the records (shadow review, 2026-11-09): a
    record's product that is its vendor's own name ('Linux', 'Linux') covers every entry
    of that vendor (KEV files the kernel as Linux 'Kernel'), and a record's product that
    KEV uses as a vendor (Google 'Android'; KEV's vendor 'Android') counts that vendor's
    entries as the same product.

    Vendors are grouped by _vendor_key, so the record's 'Apache Software Foundation' finds
    KEV's 'Apache' (shadow review, 2026-11-16). A CVE whose own KEV listing names no
    product ('Multiple Products', as for Barracuda's CVE-2026-111560 and Check Point's
    CVE-2026-123039) is placed by its CVE record's affected products instead, when the
    record has them; Check Point's line had matched the vendor's two other 'Multiple
    Products' entries and missed its Quantum Security Gateways."""
    by_vendor = {}
    for rec in (catalog or {}).values():
        by_vendor.setdefault(_vendor_key(rec.get('vendor')), []).append(rec)
    out = {}
    for c in sorted(cves):
        rec = (catalog or {}).get(c)
        prods = [(v, p) for v, p in ((records or {}).get(c) or {}).get('affected') or []
                 if v and v.lower() not in ('n/a', 'unknown')]
        if rec:
            pairs, before = [(_norm(rec.get('vendor')), _norm(rec.get('product')))], rec.get('date_added', '')
            shown = rec.get('vendor', '')
            if prods and not _core(pairs[0][1], pairs[0][0]):
                pairs = [(_norm(v), _norm(p)) for v, p in prods]
        else:
            pairs, before = [(_norm(v), _norm(p)) for v, p in prods], '9999'
            shown = prods[0][0] if prods else ''
        if not pairs:
            continue
        vendor = pairs[0][0]

        def prior(rs):
            return [r for r in rs if r['cve'] != c and r.get('date_added', '') < before]
        earlier = prior(by_vendor.get(_vendor_key(vendor), []))
        same = [r for r in earlier if any(p and (p == v or same_product(_norm(r.get('product')), p, v,
                                                                       _norm(r.get('vendor'))))
                                          for v, p in pairs)]
        for v, p in pairs:
            if p and _vendor_key(p) != _vendor_key(v) and _vendor_key(p) in by_vendor:
                alias = [r for r in prior(by_vendor[_vendor_key(p)]) if all(r is not x for x in same)]
                # KEV's vendor 'PHP' also files PHPMailer: when some of the vendor's
                # entries name the product, only those count; when none do (Android's
                # 'Framework', 'Kernel'), the vendor is the product and all of them do
                named = [r for r in alias if same_product(_norm(r.get('product')), p, p)]
                alias = named or alias
                same += alias
                earlier += [r for r in alias if all(r is not x for x in earlier)]
        out[c] = {'vendor_prior': len(earlier), 'product_prior': len(same),
                  'product_last': max((r.get('date_added', '') for r in same), default=''),
                  'ransomware_prior': any(r.get('ransomware') == 'Known' for r in same),
                  'vendor_name': shown or vendor, 'in_kev': bool(rec)}
    return out


# ------------------------------------------------------------------ the card

def card(cve, look, plugins, wp_current, history, today, eo_hit):
    """One key's scorecard rows. look is the saved record facts (or {'error': ...});
    plugins the saved WordPress.org facts by slug."""
    rows = {'cve': cve}
    if not look or look.get('error'):
        rows['record'] = 'unavailable' + (' (%s)' % look['error'] if look and look.get('error') else '')
    else:
        rows['cna'] = look.get('assigner', '')
        rows['published'] = look.get('published', '')
        if look.get('state') == 'REJECTED':
            rows['validity'] = 'Rejected'
            rows['replaced_by'] = look.get('replaced_by') or []
            rows['rejected_why'] = look.get('rejected_why', '')
        elif look.get('state') == 'PUBLISHED':
            rows['validity'] = 'Disputed' if 'disputed' in look.get('tags', []) else 'Published'
        else:
            rows['validity'] = (look.get('state') or 'Unknown state').capitalize()  # 'Reserved'
        plugin = (plugins or {}).get(look.get('wp_slug')) if look.get('wp_slug') else None
        if look.get('wp_slug'):
            rows['wp_slug'] = look['wp_slug']
        label, why = support_status(look, plugin, wp_current, today)
        rows['support'] = label
        rows['support_facts'] = why
        rows['hosted'] = 'exclusively-hosted-service' in look.get('tags', [])
        rows['lineage'] = look.get('lineage')
        rows['exploit_ref'] = bool(look.get('exploit_ref'))
        rows['ssvc'] = look.get('ssvc')
        m = re.match(r'CVE-(\d{4})-', cve, re.I)
        if m and look.get('published') and int(look['published'][:4]) - int(m.group(1)) >= OLD_ID_YEARS:
            rows['old_id'] = '%s id published in %s' % (m.group(1), look['published'][:4])
    if eo_hit:
        rows['eo_critical'] = eo_hit[0]
    h = (history or {}).get(cve.upper())
    if h:
        rows['history'] = h
    return rows


def decide(readings, cards, hit, eo_hit, changed, keyless, agency_or_research, parents_active):
    """(outcome, key, extra reasons) for version 2.

    Version 1's tree with three changes from the plan's section 6b:
      * EO-critical counts as reach for a CVE key, like a profile match. Only for a
        CVE (the analyst, 2026-11-09): a story with no id still needs an agency or
        research item or a profile match, and the EO map is neither. Before that,
        Plex2Shell (no id, news only) reached Investigate on 'QNAP' alone;
      * a key whose product will get no fix counts as reach when it is attacked, since
        then the team, not a patch, is the defense;
      * a bypass or incomplete fix of a CVE in KEV or read as attacked counts as reach.
    A rejected key leaves the tree. Targeting history and federal use change nothing.
    A flaw with no attack reports reaches Watch on the team profile match alone (hit),
    as in version 1; the EO map and the other reach never lift it.
    parents_active: the CVE ids, upper case, that are in KEV or read Reported* or
    Suspected* in this run, for the lineage rule."""
    best, by, top, extra = priority.READ, None, None, {}
    live = {k: r for k, r in readings.items() if (cards.get(k) or {}).get('validity') != 'Rejected'}
    if not live:
        live = readings  # every id withdrawn: keep version 1's reading, the reason says why
    for k, r in live.items():
        c = cards.get(k) or {}
        why = []
        reach = hit
        # cards hold the CVE keys only, so an advisory id or a story with no id never
        # takes its reach from the EO map
        if not reach and eo_hit and k in cards:
            reach = ('EO 14028 critical software', eo_hit[0])
            why.append('EO 14028 critical software: %s (%s).' % (eo_hit[0], eo_hit[1]))
        if c.get('support') == 'No fix will come' and r.get('exploitation') in priority.ACTIVE and not reach:
            reach = ('No fix will come', k)
            why.append('Attacked, and no fix will come: removing or isolating the product is the remedy.')
        lin = c.get('lineage') or {}
        par = [p for p in lin.get('parents', []) if p in parents_active]
        if par and not reach:
            reach = ('Lineage', par[0])
            why.append('The record calls it an %s of %s, which is attacked.' % (lin.get('words', 'incomplete fix'),
                                                                                 ', '.join(par)))
        # the profile alone, never this version's wider reach, watches an unattacked flaw
        o = priority.key_outcome(r, reach, changed, keyless, agency_or_research, profile=hit)
        extra[k] = why
        if by is None or priority.weight(o, r) > top:
            best, by, top = o, k, priority.weight(o, r)
    return best, by, extra.get(by, [])


def card_lines(c, today=''):
    """The rows of one card in plain words, for --priority and later the page. Rows with
    nothing to say are left out. today, the run's date, puts the year on a 'published'
    date from another year, as priority._listed does for KEV dates: 'published Jul 12' on
    CVE-2000-0411 read as this summer (shadow review, 2026-11-09)."""
    out = []
    if c.get('record'):
        out.append('CVE record %s.' % c['record'])
    if c.get('validity') == 'Rejected':
        rep = ', '.join(c.get('replaced_by') or [])
        out.append('Rejected id%s%s.' % (' (a duplicate)' if c.get('rejected_why') == 'duplicate' else '',
                                         '; use %s' % rep if rep else ''))
    elif c.get('validity') == 'Disputed':
        out.append('Disputed: the CVE record carries the disputed tag.')
    if c.get('support'):
        out.append('%s: %s' % (c['support'], ' '.join(c.get('support_facts') or [])))
    elif c.get('support_facts'):
        out.append('Maintenance: %s' % ' '.join(c['support_facts']))
    if c.get('hosted'):
        out.append('Hosted service only: the provider fixes it, customers have nothing to patch.')
    if c.get('lineage'):
        p = c['lineage'].get('parents') or []
        out.append('The record calls it an %s%s.' % (c['lineage']['words'], ' of %s' % ', '.join(p) if p else ''))
    if c.get('old_id'):
        out.append('Old flaw, new record: %s.' % c['old_id'])
    if c.get('exploit_ref'):
        out.append('The CVE record links a reference tagged as an exploit.')
    if c.get('eo_critical'):
        out.append('EO 14028 critical software: %s.' % c['eo_critical'])
    h = c.get('history')
    if h:
        if h['product_prior']:
            out.append('Attackers have used this product before: %d earlier KEV %s, the last added %s%s.' % (
                h['product_prior'], 'entry' if h['product_prior'] == 1 else 'entries', '%s, %s' % (_day(h['product_last']), h['product_last'][:4]),
                ', with known ransomware use' if h['ransomware_prior'] else ''))
        elif h['vendor_prior']:
            out.append('%s has %d earlier KEV %s; none matched this product by name.' % (
                h['vendor_name'], h['vendor_prior'], 'entry' if h['vendor_prior'] == 1 else 'entries'))
        elif h['in_kev']:
            out.append("First KEV entry for %s." % h['vendor_name'])
    if c.get('cna'):
        out.append('Assigned by %s%s.' % (c['cna'], ', published %s' % priority._listed(c['published'], today)
                                          if c.get('published') else ''))
    return out
