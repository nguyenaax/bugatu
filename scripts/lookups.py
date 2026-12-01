# -*- coding: utf-8 -*-
"""The scorecard's two lookups, run before an issue is built.

  * the CVE record, https://cveawg.mitre.org/api/cve/<id>, for every CVE the run reads
  * the WordPress.org plugin page, https://api.wordpress.org/plugins/info/1.2/, for a
    CVE whose record points at a plugin, and the current WordPress release once a run

Both are keyless JSON. Answers are cached per id under state/lookups/ and re-read after
CACHE_DAYS, at most MAX_FETCHES new calls a run, a pause between them. A failure is
recorded for that id and never raised, so a lookup can cost a row, never the issue.
Only URLs built here from a checked CVE id or plugin slug are fetched; no URL found
inside a record is ever followed.

The run saves what lookups() returns in the issue's inputs, so the issue and a replay
of it read the same facts. Delete this file, scorecard.py and their hooks in digest.py
to revert.
"""
import io, json, os, re, time, urllib.error, urllib.parse, urllib.request
from datetime import datetime, timedelta

import scorecard

CVE_URL = 'https://cveawg.mitre.org/api/cve/%s'
WP_URL = 'https://api.wordpress.org/plugins/info/1.2/?action=plugin_information&request%%5Bslug%%5D=%s'
WP_CORE_URL = 'https://api.wordpress.org/core/version-check/1.7/'
CACHE_DAYS = 7
MAX_FETCHES = 80
PAUSE = 0.3
UA = 'threat-media-digest scorecard (keyless lookups; cached)'


def get_json(url, timeout=20):
    """One GET, parsed. Replaced in the offline checks."""
    req = urllib.request.Request(url, headers={'User-Agent': UA, 'Accept': 'application/json'})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode('utf-8'))
    except urllib.error.HTTPError as e:
        # WordPress.org answers 404 with a JSON body for a closed or unknown plugin
        body = e.read()
        try:
            return json.loads(body.decode('utf-8'))
        except ValueError:
            raise e


def _path(cache_dir, kind, name):
    return os.path.join(cache_dir, kind, '%s.json' % name)


def _cached(cache_dir, kind, name, now):
    p = _path(cache_dir, kind, name)
    try:
        with io.open(p, encoding='utf-8') as f:
            c = json.load(f)
        if now - datetime.fromisoformat(c['fetched']) < timedelta(days=CACHE_DAYS):
            return c
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return None


def _save(cache_dir, kind, name, now, body=None, error=None):
    p = _path(cache_dir, kind, name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    c = {'fetched': now.isoformat(), 'body': body, 'error': error}
    with io.open(p, 'w', encoding='utf-8', newline='') as f:
        json.dump(c, f, ensure_ascii=False)
    return c


class _Budget(object):
    def __init__(self, n):
        self.left = n

    def take(self):
        if self.left <= 0:
            return False
        self.left -= 1
        return True


def _get(cache_dir, kind, name, url, now, budget, pause):
    c = _cached(cache_dir, kind, name, now)
    if c is not None:
        return c
    if not budget.take():
        return {'body': None, 'error': 'not fetched: this run reached its lookup limit'}
    try:
        body = get_json(url)
        c = _save(cache_dir, kind, name, now, body=body)
    except Exception as e:
        c = _save(cache_dir, kind, name, now, error='%s: %s' % (type(e).__name__, e))
    if pause:
        time.sleep(pause)
    return c


def lookups(cves, cache_dir, now, catalog, max_fetches=None, pause=None):
    """{'cve': facts by id, 'plugins': facts by slug, 'wp_current': '7.1.4' or '',
    'history': KEV history by id, 'errors': count}. Never raises."""
    budget = _Budget(MAX_FETCHES if max_fetches is None else max_fetches)
    pause = PAUSE if pause is None else pause
    out = {'cve': {}, 'plugins': {}, 'wp_current': '', 'history': {}, 'errors': 0}
    for c in sorted({x.upper() for x in cves}):
        if not scorecard.CVE_FULL.match(c):
            continue
        got = _get(cache_dir, 'cve', c, CVE_URL % c, now, budget, pause)
        body = got.get('body')
        if got.get('error') or not isinstance(body, dict) or not isinstance(body.get('cveMetadata'), dict):
            # cveawg answers an unknown or unserved id with a JSON error body and a 404,
            # which get_json returns as a body (WordPress.org needs that); it is no record
            why = got.get('error') or (body.get('error') if isinstance(body, dict) else '') or 'no record'
            out['cve'][c] = {'error': 'no CVE record (%s)' % why if not got.get('error') else why}
            out['errors'] += 1
            continue
        try:
            out['cve'][c] = scorecard.record_facts(got['body'])
        except Exception as e:
            out['cve'][c] = {'error': 'unreadable record: %s' % type(e).__name__}
            out['errors'] += 1
    slugs = sorted({f['wp_slug'] for f in out['cve'].values() if f.get('wp_slug')})
    for s in slugs:
        if not scorecard.SLUG_RE.match(s):
            continue
        got = _get(cache_dir, 'wp', s, WP_URL % urllib.parse.quote(s), now, budget, pause)
        if got.get('error') or not isinstance(got.get('body'), dict):
            out['errors'] += 1
            continue
        out['plugins'][s] = scorecard.plugin_facts(got['body'])
    if slugs:
        got = _get(cache_dir, 'wp', '_core', WP_CORE_URL, now, budget, pause)
        try:
            out['wp_current'] = got['body']['offers'][0]['current']
        except (TypeError, KeyError, IndexError):
            out['errors'] += 1
    out['history'] = scorecard.kev_history(
        [c for c in out['cve'] if not out['cve'][c].get('error')] + [c.upper() for c in cves if c.upper() in (catalog or {})],
        catalog, out['cve'])
    return out
