# -*- coding: utf-8 -*-
"""The story priority marker: which stories a threat intel team should open today.

Rule-based and deterministic, with no model and no lookup beyond the KEV catalog the
digest already downloads. It reads the lanes after the AI second read's moves (since
2026-11-17), as the page does, and an AI group can lift an unlinked attack report from
Read only to Watch (digest.lift_ai_groups); no model decides an Investigate. Source count is never an input: coverage tracks
newsworthiness, not danger.

This module holds the parts that need nothing from the feeds: the team profile and
its matcher, the change comparison, the decision tree and its plain-words reasons.
digest.py gathers the readings these read (exploitation per key, the compromise-check
flag, a Metasploit module) from the stories it built.

Three outcomes, each defined by what the analyst does:

  Investigate today   open it: trace the claim to the primary records, collect
                      indicators, look for it in the estate, pass leads on
  Watch for change    nothing yet; the digest says when it changes
  Read only           read the headline; no follow-up
"""
import io, json, re
from datetime import date, timedelta

INVESTIGATE, WATCH, READ = 'Investigate today', 'Watch for change', 'Read only'
OUTCOMES = [READ, WATCH, INVESTIGATE]  # lowest first
RANK = {o: n for n, o in enumerate(OUTCOMES)}


# ------------------------------------------------------------------------ profile

def load_profile(path):
    """A team profile file: {'name': ..., 'requirements': [{'label': ..., 'terms': [...]}]}.

    Raises ValueError naming the file and the problem, so a broken profile stops the
    run before anything is fetched, as a broken keys.json does.
    """
    try:
        with io.open(path, encoding='utf-8') as f:
            p = json.load(f)
    except (OSError, ValueError) as e:
        raise ValueError('profile %s: %s' % (path, e))
    if not isinstance(p, dict) or not isinstance(p.get('name'), str) or not p['name'].strip():
        raise ValueError('profile %s: needs a "name"' % path)
    reqs = p.get('requirements')
    if not isinstance(reqs, list) or not reqs:
        raise ValueError('profile %s: needs a non-empty "requirements" list' % path)
    for n, r in enumerate(reqs, 1):
        if not isinstance(r, dict) or not isinstance(r.get('label'), str) or not r['label'].strip():
            raise ValueError('profile %s: requirement %d needs a "label"' % (path, n))
        terms = r.get('terms')
        if not isinstance(terms, list) or not terms or not all(isinstance(t, str) and t.strip() for t in terms):
            raise ValueError('profile %s: requirement %d ("%s") needs a list of terms' % (path, n, r['label']))
    return p


def term_re(term):
    """Whole word, case-insensitive. Lookarounds instead of \\b, so terms that end in
    punctuation (Node.js, crates.io) still match, and 'ShinyHunters-Exploited' counts."""
    return re.compile(r'(?<!\w)%s(?!\w)' % re.escape(term), re.I)


def match(profile, texts):
    """(requirement label, term) for the first term in profile order that a text names,
    or None. The texts are a story's title, its own headlines and its KEV vendor and
    product, never a summary: a vendor in a summary is often a citation, not the
    subject."""
    if not profile:
        return None
    for r in profile['requirements']:
        for t in r['terms']:
            rx = term_re(t)
            if any(rx.search(x or '') for x in texts):
                return r['label'], t
    return None


# ----------------------------------------------------------------------- readings
#
# A reading is per key (CVE or advisory id), or one for the whole story under the key
# '' when the story has no id. digest.priority_readings builds them:
#
#   exploitation     'Reported*', 'Suspected*' or 'No Known*' (provisional, so the
#                    shared ladder's asterisk; never 'Confirmed*')
#   kev, kev_added   in CISA's KEV catalog, and the date it was added
#   forensic_triage  CISA asks agencies to check for compromise, not only to patch
#   ransomware       KEV's known ransomware use: 'Known', 'Unknown' or ''
#   module           a Rapid7 Metasploit Wrap Up named the key
#   outlets          sources whose own wording reports the exploitation
#   news_only        the only basis is news outlets: no KEV, agency or research item

EXPLOIT_RANK = {'No Known*': 0, 'Suspected*': 1, 'Reported*': 2}
ACTIVE = ('Reported*', 'Suspected*')
STORY = ''  # the reading key of a story with no CVE or advisory id

# A KEV listing older than this is old news: the flaw was attacked before, and a story new
# to the digest about it is new coverage, not a new attack. 90 days (the analyst,
# 2026-11-06) keeps a fresh n-day through its main exploitation wave: BeyondTrust Remote
# Support's CVE-2026-102764, listed Oct 16 and written up by Rapid7 on Oct 30, stays new.
OLD_LISTING_DAYS = 90


def old_listing(r, today):
    """True when a key reads as attacked only because CISA listed it in KEV more than
    OLD_LISTING_DAYS ago, and none of its items reports attacks (the readings' outlets)."""
    if not (r.get('kev') and r.get('kev_added') and today) or r.get('outlets'):
        return False
    try:
        cut = date.fromisoformat(today[:10]) - timedelta(days=OLD_LISTING_DAYS)
    except ValueError:
        return False
    return r['kev_added'][:10] < cut.isoformat()


def old_flaw_only(readings, today):
    """True when every key that reads as attacked or probed does so only from an old KEV
    listing. For such a story, being new to the digest is not a change (the analyst,
    2026-11-06): SANS ISC's Nov 5 diary on scans for Cisco IOS XE's CVE-2023-20198, in
    KEV since Oct 16, 2023, was a new story and read Investigate in version 2. A new
    attack report in the items, or a new KEV listing, still counts."""
    active = [r for r in readings.values() if r.get('exploitation') in ACTIVE]
    return bool(active) and all(old_listing(r, today) for r in active)


def saved_readings(readings, before=None):
    """The fields a reading is compared on next time, as stories.json keeps them.
    before is the story's saved readings from its last issue, if any."""
    out = {}
    for k, r in readings.items():
        out[k] = {f: r.get(f) for f in ('exploitation', 'kev', 'kev_added', 'forensic_triage', 'ransomware', 'module')}
        # whether the items themselves have reported attacks, so a KEV-listed key whose
        # first attack report arrives later reads as changed (saved since 2026-11-06).
        # Once true it stays true: until 2026-11-17 it was the day's items only, so a day
        # whose items reported none made the next attack report 'first' again, and
        # PHP2Shell, attacked since Oct 30, read Investigate on Nov 17 on 'Attacks now
        # reported by Cybersecurity Dive' (found replaying the shadow review's fixes)
        # Set by attack reports only (code review, 2026-11-17): a scanning-only day used to
        # set it too, and carried for good it would hide the first real attack report on
        # a key CISA lists later.
        out[k]['reported'] = (r.get('exploitation') == 'Reported*' and bool(r.get('outlets'))) \
            or bool(((before or {}).get(k) or {}).get('reported'))
    return out


def _name(k):
    return ' (%s)' % k if k else ''


def _listed(iso, today=''):
    """A KEV listing date, 'Oct 16', with the year when it is not the run's year:
    'Oct 16, 2023' must not read as last month."""
    d = _day(iso)
    if iso and today and iso[:4] != today[:4] and re.match(r'\d{4}-', iso):
        d = '%s, %s' % (d, iso[:4])
    return d


def changes(readings, prev, is_new, last_issue, correction=False, own_agency_or_research=False, old_flaw=False,
            joined=()):
    """(what changed since the story was last read, in plain words; baseline flag).

    Only these count, from the plan's section 5a: a new story; a KEV listing; a higher
    exploitation reading; a Metasploit module; known ransomware use; the first agency
    or research-team item; a correction. More coverage is not a change.

    Two more since the shadow review of 2026-11-16, both a new victim or flaw rather
    than more coverage: a CVE new to the story whose own items report attacks or
    probing (on Nov 13 PHP2Shell gained Check Point's CVE-2026-123039, exploited, and
    read 'No new ... attack report'); and joined, the sources of today's items that
    joined the story on a vendor or product name and report attacks (the Nov 2
    GitLab story beside 'Over 1,000 GitLab servers vulnerable to ongoing RCE attacks').
    A new CVE no item reports attacked is not counted: decide() reads one change for the
    whole story, so a second flaw patched in the same release would send an old attacked
    key back to Investigate.

    prev is the story's saved marker state from stories.json. A story saved before the
    marker existed has none, the first run after it was built included. That run has
    nothing to compare against, so for such a story only a KEV listing added on or
    after the last issue's date, or a correction, counts. The flag says so, and the
    next run compares properly. Without this rule, day one would read every story as
    changed and the shadow numbers would say nothing.

    old_flaw: old_flaw_only(readings, today). A new story about a flaw CISA listed in KEV
    more than OLD_LISTING_DAYS ago, with no item reporting attacks, has nothing new.
    """
    if is_new:
        return ([] if old_flaw else ['New story.']), False
    out = []
    if prev is None:
        for k, r in readings.items():
            if r.get('kev') and last_issue and (r.get('kev_added') or '') >= last_issue:
                out.append("Added to CISA's KEV catalog since the last issue%s." % _name(k))
        if correction:
            out.append('Includes a correction or retraction.')
        return out, True
    pr = prev.get('readings') or {}
    pmax = max([EXPLOIT_RANK.get(x.get('exploitation'), 0) for x in pr.values()] or [0])
    had_id = any(x != STORY for x in pr)
    for k, r in readings.items():
        p = pr.get(k)
        listed = r.get('kev') and not (p or {}).get('kev') and (
            p is not None or bool(last_issue and (r.get('kev_added') or '') >= last_issue))
        if listed:
            out.append("Added to CISA's KEV catalog since the last issue%s." % _name(k))
        before = EXPLOIT_RANK.get(p.get('exploitation'), 0) if p else pmax
        if EXPLOIT_RANK.get(r.get('exploitation'), 0) > before and not listed:
            out.append(('Now reported as exploited%s.' if r['exploitation'] == 'Reported*'
                        else 'Now reported as scanned or probed%s.') % _name(k))
        elif p is None and k != STORY and had_id and not listed and r.get('exploitation') in ACTIVE and r.get('outlets'):
            # a story that held an id before; one that only now gets its first id has
            # found its flaw's number, not a new flaw. Its own items must report the
            # attacks: an old KEV listing alone is an attack from before, not news
            out.append(('A new CVE joined the story, reported as exploited%s.' if r['exploitation'] == 'Reported*'
                        else 'A new CVE joined the story, reported as scanned or probed%s.') % _name(k))
        if (r.get('kev') and r.get('outlets') and p is not None and p.get('reported') is False
                and EXPLOIT_RANK.get(r.get('exploitation'), 0) <= before):
            # in KEV already, so the reading stays Reported*; the items' first attack
            # report is still news. A reading saved before 2026-11-06 has no 'reported'.
            out.append('Attacks now reported by %s%s.' % (_and(r['outlets']), _name(k)))
        if r.get('module') and not (p or {}).get('module'):
            out.append('Rapid7 announced a Metasploit module%s.' % _name(k))
        if r.get('ransomware') == 'Known' and (p or {}).get('ransomware') != 'Known':
            out.append('CISA now lists known ransomware use%s.' % _name(k))
    # own_agency_or_research: today has an agency or research item of the story's own,
    # not a roundup shared with other stories (2026-11-19). prev's flag is what
    # mark_priority saved: set by an own item, cleared by a run with none, kept by a run
    # with only shared roundups
    if own_agency_or_research and not prev.get('agency_or_research'):
        out.append('First item from an agency or a research team.')
    if joined:
        out.append('Attacks reported in an item that joined on the vendor or product name, by %s.' % _and(joined))
    if correction:
        out.append('Includes a correction or retraction.')
    return out, False


# --------------------------------------------------------------------------- tree

# Reason lines that say what the rule counts, not more (shadow review, 2026-11-09):
# 'Nothing has changed' read false beside a card with a new item that day, and 'no vendor
# or agency source in the feeds yet' sat beside a SANS ISC item about scans, which the
# rule rightly did not count since it reported no attack. On 2026-11-13 the earlier
# wording, 'No new ... attack report', sat beside two new attack reports on PHP2Shell:
# more outlets reporting attacks already reported is not counted, and the line says so.
NO_CHANGE = ('Nothing the marker counts as new since the story was last in an issue: no KEV listing, '
             'first attack report, newly attacked CVE, exploit module or first agency or research item of its own. '
             'More outlets reporting the same attacks do not count.')
NEWS_ONLY_ATTACKS = 'Reported by news outlets only; no vendor or agency item reports the attacks yet.'
NEWS_ONLY_SCANS = 'Reported by news outlets only; no vendor or agency item reports the scanning yet.'
# The two team profile lines say what match() found, not what the flaw is in (Nov 17,
# after PHP2Shell's headlines named ESXi as wiped hosts). PROFILE_ONLY sits above the
# line naming the entry and where it can come from. NOT_REACHED says no entry matched,
# which stays true where no match ran: wrap-up rows, and runs with no profile.
PROFILE_ONLY = 'Watched because a team profile entry is named; no attacks reported yet.'
NOT_REACHED = 'No team profile entry matched, and CISA has not asked agencies to check for compromise.'


def key_outcome(r, hit, changed, keyless, agency_or_research, profile=None):
    """One key's outcome, from the plan's section 5b.

    hit is what counts as reach: the team profile match in version 1, and in version 2
    the profile or the scorecard's own reach (EO 14028 software, no fix coming, an
    attacked parent). profile is the team profile match alone. A flaw in the team
    profile with no attack reports is worth watching (the analyst, 2026-11-09, after
    Langflow's critical flaws and SonicWall's end-of-life GMS sat at Read only): Watch,
    flagged PROFILE_ONLY, and the first attack report or KEV listing is a change that
    takes it to Investigate. Only the profile does this, never version 2's wider reach,
    or every unattacked Windows or Chrome flaw would be watched."""
    active = r.get('exploitation') in ACTIVE
    reach = bool(r.get('forensic_triage')) or bool(hit)
    if active and reach and changed:
        o = INVESTIGATE
    elif active or r.get('module') or profile:
        o = WATCH
    else:
        o = READ
    # A story with no id rests on one headline's wording, so it needs an agency or
    # research item, a profile match, or (since the shadow review of 2026-11-16) two or
    # more outlets reporting the attacks before it is worth watching: one product's
    # vendor-confirmed attacks, reported by three outlets with no CVE yet, sat at Read
    # only on Nov 11 and 12.
    if keyless and o == WATCH and not hit and not agency_or_research and not several_outlets(r):
        o = READ
    return o


MIN_OUTLETS = 2
SEVERAL_OUTLETS = 'No CVE id yet; two or more outlets report the attacks.'


def several_outlets(r):
    """True when a reading reports attacks from at least MIN_OUTLETS sources that are
    not social posts (lane_reading counts them as 'news_outlets'): two posts are not two
    outlets. Scanning or probing reports do not count; only attacks."""
    return bool(r) and r.get('exploitation') == 'Reported*' and (r.get('news_outlets') or 0) >= MIN_OUTLETS


def weight(o, r):
    """How a key ranks for driving its story: its outcome, then whether it is attacked,
    probed or has a module, so a Watch from attacks drives the story's reasons ahead of
    a Watch that rests on the profile alone."""
    return RANK[o], bool(r.get('exploitation') in ACTIVE or r.get('module'))


def decide(readings, hit, changed, keyless=False, agency_or_research=False):
    """(outcome, the key that drove it). The story takes its highest key's outcome;
    a tie goes to the first key in the story's own order, so the result is stable,
    except that an attacked key wins a tie with one watched for the profile alone."""
    best, by, top = READ, None, None
    for k, r in readings.items():
        o = key_outcome(r, hit, changed, keyless, agency_or_research, profile=hit)
        if by is None or weight(o, r) > top:
            best, by, top = o, k, weight(o, r)
    return best, by


def profile_only(outcome, r, hit):
    """True when a key is at Watch only because the team profile names it: no attack,
    probing or module reported. Its reasons open with PROFILE_ONLY."""
    return bool(outcome == WATCH and hit and r and r.get('exploitation') not in ACTIVE and not r.get('module'))


def _and(xs):
    xs = list(xs)
    return xs[0] if len(xs) == 1 else '%s and %s' % (', '.join(xs[:-1]), xs[-1])


def _day(iso):
    """'2026-10-16' as 'Oct 16'."""
    m = re.match(r'(\d{4})-(\d{2})-(\d{2})', iso or '')
    if not m:
        return iso or ''
    months = 'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split()
    return '%s %d' % (months[int(m.group(2)) - 1], int(m.group(3)))


def reasons(outcome, key, r, hit, changed_list, lane='', today='', old_flaw=False):
    """The outcome's reasons in plain words, for the badge to print as they are.
    Rule names never appear. Read only has none, as it gets no badge. today, the run's
    date, puts the year on a KEV listing from another year; old_flaw is changes()'s."""
    if outcome == READ or r is None:
        return []
    out = []
    e = r.get('exploitation')
    if e == 'Reported*':
        if r.get('kev'):
            out.append("Listed in CISA's KEV catalog%s, added %s." % (_name(key), _listed(r.get('kev_added'), today)))
        elif r.get('outlets'):
            # from the words the outlets used, not the lane: a story in the Supply chain
            # group can hold a CVE whose own items report plain exploitation
            what = 'Supply chain attack reported' if r.get('supply') else 'Reported as exploited'
            out.append('%s by %s.' % (what, _and(r['outlets'])))
        if r.get('news_only'):
            out.append(NEWS_ONLY_ATTACKS)
        if key == STORY and outcome == WATCH and several_outlets(r) and not hit:
            out.append(SEVERAL_OUTLETS)
    elif e == 'Suspected*':
        out.append('Scanning or probing reported%s.' % (' by %s' % _and(r['outlets']) if r.get('outlets') else ''))
        if r.get('news_only'):
            out.append(NEWS_ONLY_SCANS)
    elif r.get('module'):
        out.append('Public exploit module, no attacks reported yet: Rapid7 announced a Metasploit module%s.'
                   % _name(key))
    elif profile_only(outcome, r, hit):
        out.append(PROFILE_ONLY)
    if r.get('forensic_triage'):
        out.append('CISA asks agencies to check for compromise%s.' % _name(key))
    if hit:
        # where the match came from, not what the flaw is in: PHP2Shell read 'Matches the
        # team profile: Hypervisors, ESXi' (Nov 17) because two headlines said attackers
        # used it to wipe ESXi hosts. match() does not say which text named the term.
        out.append('The story name, a headline or a KEV record names a team profile entry: %s, %s.' % hit)
    if outcome == INVESTIGATE:
        out += changed_list
    elif e in ACTIVE:
        reached = bool(r.get('forensic_triage') or hit)
        if not reached:
            out.append(NOT_REACHED)
        # printed whether or not v1 reached it: version 2 can reach a key v1 does not
        # (EO 14028 software), drops the line above, and still needs this one
        if old_flaw and not changed_list:
            out.append("New to the digest, but CISA listed the flaw in KEV on %s and no item reports new attacks; "
                       "coverage or scans of an old flaw are not a change." % _listed(r.get('kev_added'), today))
        elif reached and not changed_list:
            out.append(NO_CHANGE)
    return out
