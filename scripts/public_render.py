# -*- coding: utf-8 -*-
"""The Bugatu public showcase render: the pages of a range of saved issues, rendered so
anyone may see them, into a folder of their own. Spec: the Bugatu public showcase spec,
sections 3.1 (P1, P2), 3.2 (R1 to R4), 3.3 (L4) and 3.6 (A2, A3); plan PR 2.

It never renders in the live checkout and never writes to the live state. In order:
1. checks its inputs, and refuses a source tree with uncommitted changes, an output
   folder that is not empty, a reports clone that is not the public cve-reports repo, and
   a range with no saved issue;
2. builds a copied tree in a temporary folder: git archive of threat-media-digest/ at the
   named commit, with an empty digests/ (a page committed there never ships) and a
   state/ holding only the chosen issues and the live seen.json without its record of the
   private layer (the live file is never edited; stories.json is not copied);
3. runs feeds.json and each chosen issue through showcase.Filter, which must return them
   unchanged (L4), then applies the review removals (A2, A3);
4. runs digest.py --rerender in the copy as its own process, with every DIGEST_ setting
   of the caller dropped and DIGEST_PUBLIC and DIGEST_REPORTS_REPO set (R2, R3);
5. copies out only the expected pages (P1, P2), checks that no removed sentence or post
   is left on them, copies docs/bugatu-workflow.html beside them as committed, so the
   README can link the diagram on the Pages site, and writes snapshot.json: both commits
   and the render date (R4);
6. hashes the live state/ and digests/ before and after, and fails if either changed (R1).
Any refusal raises RenderRefused and leaves the output folder as it found it.

    python public_render.py --reports-clone <clone> --out <folder> [--removals <json>]
        [--from 2026-10-31] [--to 2026-11-28] [--commit HEAD]

The removals file, kept private because it repeats what it removes, is keyed by issue date:

    {"2026-11-10": [{"card": "<card id>", "sentence": "<exact text>", "reason": "..."},
                    {"card": "week_brief", "sentence": "<exact text>", "reason": "..."},
                    {"post": "<post link>", "reason": "..."}]}

Then run both gates over the output (public_checks.py).
"""
import argparse, copy, hashlib, io, json, os, re, shutil, subprocess, sys, tarfile, tempfile
from datetime import date, datetime

HERE = os.path.dirname(os.path.abspath(__file__))
TMD = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import issue  # noqa: E402
import published  # noqa: E402
import showcase  # noqa: E402

SUBDIR = 'threat-media-digest'
DEFAULT_FROM, DEFAULT_TO = '2026-10-31', '2026-11-28'
WEEK_BRIEF = 'week_brief'
WORKFLOW_PAGE = 'bugatu-workflow.html'   # docs/ page copied beside the issues (README link)


class RenderRefused(RuntimeError):
    """The render stopped before shipping anything, for the reason given."""


# --- the pages a range ships (P1) ----------------------------------------------------------

def expected_pages(days, cves):
    """The page paths, relative to the output folder, that a render of these saved issue
    days ships: each day's page and Left out page, the week page of every week holding one,
    weekly.html and index.html, and with any published report the reports index and one
    page per report."""
    pages = {'weekly.html', 'index.html'}
    for d in days:
        pages.update(('%s.html' % d, issue.left_out_name(d), issue.week_page(d)))
    if cves:
        pages.add(published.INDEX_HREF)
        pages.update(published.page_href(c) for c in cves)
    return sorted(pages)


# --- the review removals (A2, A3) ----------------------------------------------------------

def _summaries(data, card):
    """The summaries an entry's card name points at: the week in brief, or every card with
    that id (one id is one card on an issue)."""
    if card == WEEK_BRIEF:
        return [data[WEEK_BRIEF]] if isinstance(data.get(WEEK_BRIEF), dict) else []
    return [c['summary'] for ln in data.get('lanes') or [] for c in ln.get('cards') or []
            if c.get('id') == card and isinstance(c.get('summary'), dict)]


def _drop_posts(data, link):
    """Removes the post with this link from every list an issue prints posts from; returns
    how many it removed."""
    gone = 0

    def keep(posts):
        nonlocal gone
        kept = [p for p in posts or [] if not (isinstance(p, dict) and p.get('link') == link)]
        gone += len(posts or []) - len(kept)
        return kept
    for ln in data.get('lanes') or []:
        for c in ln.get('cards') or []:
            if c.get('social'):
                c['social'] = keep(c['social'])
            # a card's first-post line, which carries only the post's text and link
            fp = c.get('first_post')
            if isinstance(fp, dict) and fp.get('link') == link:
                del c['first_post']
                gone += 1
    for key in ('social', 'social_left_out'):
        if data.get(key):
            data[key] = keep(data[key])
    return gone


def apply_removals(data, entries):
    """A copy of a saved issue with the review's removals applied: each named sentence
    leaves its summary, never reworded, and the summary counts it in review_removed (A2);
    each named post leaves the card, its first-post line, the Social posts panel or the
    Left out page, and the counts come down to match (A3). An entry that names nothing,
    names both a sentence and a post, gives no reason or matches nothing raises
    RenderRefused, so a stale removals file stops the render. Refusals name an entry by
    its place in the day's list, never by its text, since the removals file stays private."""
    before = data
    out = copy.deepcopy(data)
    day = data.get('date')
    for n, entry in enumerate(entries or [], 1):
        where = 'removal %d for %s' % (n, day)
        if not isinstance(entry, dict) or not str(entry.get('reason') or '').strip():
            raise RenderRefused('%s gives no reason' % where)
        if entry.get('sentence') is not None and entry.get('post') is not None:
            raise RenderRefused('%s names both a sentence and a post; give each its own entry' % where)
        if entry.get('sentence') is not None:
            sms = _summaries(out, entry.get('card'))
            if not sms:
                raise RenderRefused('%s: its card has no summary on that day' % where)
            hit = False
            for sm in sms:
                kept = [s for s in sm.get('sentences') or [] if s.get('text') != entry['sentence']]
                if len(kept) < len(sm.get('sentences') or []):
                    sm['review_removed'] = sm.get('review_removed', 0) + len(sm['sentences']) - len(kept)
                    sm['sentences'] = kept
                    hit = True
            if not hit:
                raise RenderRefused('%s: its sentence is not in that card\'s summary' % where)
        elif entry.get('post'):
            if not _drop_posts(out, entry['post']):
                raise RenderRefused('%s: its post is not on that day\'s issue' % where)
        else:
            raise RenderRefused('%s names no sentence or post' % where)
    # the filter's recount: each card's 'N social posts' and the issue's post counts
    showcase._recount(before, out)
    return out


def _no_repeats(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise RenderRefused('the removals file names a key more than once: %s'
                            % ', '.join(sorted(set(k for k in keys if keys.count(k) > 1))))
    return dict(pairs)


def load_removals(path):
    """{date: [removal]} from the private removals file. A date written any other way than
    YYYY-MM-DD (2026-11-5), or written twice, refuses: either would leave a removal
    unapplied without a word."""
    if path is None:
        return {}
    if not os.path.isfile(path):
        raise RenderRefused('the removals file does not exist')
    try:
        with io.open(path, encoding='utf-8-sig') as f:
            rem = json.load(f, object_pairs_hook=_no_repeats)
    except (ValueError, OSError) as err:
        raise RenderRefused('the removals file cannot be read as JSON (%s)' % type(err).__name__)
    if not isinstance(rem, dict) or not all(isinstance(v, list) for v in rem.values()):
        raise RenderRefused('the removals file must map issue dates to lists of removals')
    for d in rem:
        if parse_day(d) != d:
            raise RenderRefused('the removals file writes the date %r; write it as %s' % (d, parse_day(d)))
    return rem


# --- helpers ---------------------------------------------------------------------------------

def parse_day(text):
    try:
        return datetime.strptime(text, '%Y-%m-%d').strftime('%Y-%m-%d')
    except (TypeError, ValueError):
        raise RenderRefused('%r is not a date (YYYY-MM-DD)' % (text,))


def run(args, cwd, env=None, timeout=600):
    try:
        return subprocess.run(args, cwd=cwd, capture_output=True, env=env, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as err:
        raise RenderRefused('%s failed: %s' % (args[0], err))


def git(cwd, *args):
    res = run(['git'] + list(args), cwd)
    if res.returncode:
        raise RenderRefused('git %s failed in %s: %s' % (' '.join(args), cwd,
                                                        res.stderr.decode('utf-8', 'replace').strip()[:300]))
    return res.stdout.decode('utf-8', 'replace').strip()


def tree_hash(folder):
    """One hash of every file's path and bytes under folder ('' when there is no folder)."""
    if not os.path.isdir(folder):
        return ''
    h = hashlib.sha256()
    for root, dirs, files in os.walk(folder):
        dirs.sort()
        for name in sorted(files):
            p = os.path.join(root, name)
            h.update(os.path.relpath(p, folder).replace(os.sep, '/').encode('utf-8') + b'\0')
            with open(p, 'rb') as f:
                h.update(hashlib.sha256(f.read()).digest())
    return h.hexdigest()


def extract(tar_bytes, dest):
    with tarfile.open(fileobj=io.BytesIO(tar_bytes)) as tf:
        if hasattr(tarfile, 'data_filter'):
            tf.extractall(dest, filter='data')
        else:  # Python before 3.12: refuse any member that would land outside dest
            root = os.path.realpath(dest)
            for m in tf.getmembers():
                target = os.path.realpath(os.path.join(dest, m.name))
                if os.path.commonpath([root, target]) != root or m.issym() or m.islnk():
                    raise RenderRefused('the archive holds an unsafe member: %s' % m.name)
            tf.extractall(dest)


def write_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with io.open(path, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)


# what the render process may see of the caller's environment: enough for Python, git and
# the time zone to work, and nothing else, so no DIGEST_ setting (the private research or
# backup folder), model key, PYTHONPATH or GIT_DIR reaches it
ENV_KEEP = ('SYSTEMROOT', 'SYSTEMDRIVE', 'WINDIR', 'COMSPEC', 'PATH', 'PATHEXT', 'TEMP', 'TMP', 'TMPDIR',
            'USERPROFILE', 'HOME', 'HOMEDRIVE', 'HOMEPATH', 'APPDATA', 'LOCALAPPDATA', 'PROGRAMDATA',
            'LANG', 'LC_ALL', 'TZ')
# the render runs with -E (no PYTHON* settings) and -X utf8 (UTF-8 output on Windows pipes)
PYTHON_FLAGS = ['-E', '-X', 'utf8']


def render_env(clone):
    """The render process's environment: the kept names of the caller's, plus the two
    settings the public render needs."""
    keep = {k.upper() for k in ENV_KEEP}
    env = {k: v for k, v in os.environ.items() if k.upper() in keep}
    env.update({'DIGEST_PUBLIC': '1', published.ENV: clone})
    return env


# digest.py's log lines for a report layer that failed (its REPORT_PAGE_TROUBLE, with the
# 'report page ... left off' form checked beside it); the render must not ship without it
QUIET = ('published reports: left off', 'report pages: not written')


def code_commit(folder):
    """The commit of the checkout holding folder, marked when its threat-media-digest has
    uncommitted changes, or None outside a checkout."""
    try:
        head = run(['git', 'rev-parse', 'HEAD'], folder, timeout=30)
        if head.returncode:
            return None
        dirty = run(['git', 'status', '--porcelain', '--', '..'], folder, timeout=30)
        return head.stdout.decode().strip() + (' plus uncommitted changes' if dirty.stdout.strip() else '')
    except RenderRefused:
        return None


def read_json(path, what):
    try:
        with io.open(path, encoding='utf-8-sig') as f:
            return json.load(f)
    except (ValueError, OSError) as err:
        raise RenderRefused('%s cannot be read as JSON (%s)' % (what, type(err).__name__))


def removed_forms(data, entry):
    """What must not be left on any page once a removal applies: the sentence, or the
    post's link and the start of its text (the text found on the issue before removal)."""
    if entry.get('sentence'):
        return [entry['sentence']]
    link = entry.get('post')
    if not link:
        return []
    out = [link]
    posts = [p for ln in data.get('lanes') or [] for c in ln.get('cards') or []
             for p in (c.get('social') or []) + ([c['first_post']] if isinstance(c.get('first_post'), dict) else [])]
    posts += list(data.get('social') or []) + list(data.get('social_left_out') or [])
    for p in posts:
        text = ' '.join(str(p.get('text') or '').split()) if isinstance(p, dict) and p.get('link') == link else ''
        if len(text) >= 20:
            out.append(text[:60])
    return out


def home_free(text):
    """text with the home folder written as ~, in any case and in Windows, forward-slash and
    Git Bash drive-folder forms, for messages that reach a terminal or log. Run it before
    any cut, so a cut never leaves part of the folder name behind."""
    drive, rest = os.path.splitdrive(os.path.expanduser('~'))
    parts = [p for p in re.split(r'[\\/]+', rest) if p]
    if not parts:
        return text
    body = r'[\\/]+' + r'[\\/]+'.join(re.escape(p) for p in parts)
    forms = [re.escape(drive) + body, '/' + re.escape(drive[0]) + body] if drive else []
    return re.sub('|'.join(forms + [body]), '~', text, flags=re.I)


# --- the render ------------------------------------------------------------------------------

def build(source, commit, live_state, live_digests, first, last, reports_clone, removals, out, log=print):
    """Renders the saved issues dated first to last into out; returns the snapshot record it
    wrote to out/snapshot.json. Raises RenderRefused, writing nothing to out, when any
    check fails."""
    first, last = parse_day(first), parse_day(last)
    if first > last:
        raise RenderRefused('the range %s to %s ends before it starts' % (first, last))
    if os.path.isdir(out) and os.listdir(out):
        raise RenderRefused('the output folder %s is not empty' % home_free(out))
    if os.path.exists(out) and not os.path.isdir(out):
        raise RenderRefused('the output %s is not a folder' % home_free(out))
    real_out = os.path.realpath(out)
    for name, folder in (('live state', live_state), ('live pages', live_digests), ('source checkout', source)):
        try:
            under = os.path.commonpath([os.path.realpath(folder), real_out]) == os.path.realpath(folder)
        except ValueError:  # another drive
            under = False
        if under:
            # the live checks hash the live folders, and a failed render empties out
            raise RenderRefused('the output folder is inside the %s; choose a folder outside it' % name)
    rem = load_removals(removals)

    # the reports clone: the public repo, readable at origin/main (R3)
    clone = os.path.abspath(reports_clone or '')
    if not published.is_public_clone(clone):
        raise RenderRefused('%s is not a clone of %s' % (reports_clone, published.REPO_URL))
    problem = published.index_problem(clone)
    if problem:
        raise RenderRefused(problem)
    reports_commit = git(clone, 'rev-parse', 'origin/%s' % published.BRANCH)
    cves = set(published.load(clone))

    # the source: a named commit, from a tree with nothing uncommitted (R4)
    source = os.path.abspath(source)
    skills_commit = git(source, 'rev-parse', '--verify', '%s^{commit}' % commit)
    if git(source, 'status', '--porcelain', '--untracked-files=all', '--', SUBDIR):
        raise RenderRefused('%s has uncommitted changes under %s; commit them or render a clean checkout'
                            % (home_free(source), SUBDIR))
    # the filter, the page list and the leftover check run from this script's own checkout,
    # which the snapshot records beside the commit that renders (code review, finding 5)
    gate_commit = code_commit(HERE)

    issues_dir = os.path.join(live_state, 'issues')
    days = sorted(n[:-5] for n in (os.listdir(issues_dir) if os.path.isdir(issues_dir) else [])
                  if re.match(r'^\d{4}-\d{2}-\d{2}\.json$', n) and first <= n[:-5] <= last)
    if not days:
        raise RenderRefused('no saved issue is dated %s to %s in %s' % (first, last, home_free(issues_dir)))
    for d in rem:
        if not first <= d <= last:
            log('removals for %s: outside the range, not applied' % d)
        elif d not in days and rem[d]:
            # a removal for a day with no saved issue would otherwise go unapplied unseen
            raise RenderRefused('the removals name %s, which has no saved issue' % d)

    live_before = (tree_hash(live_state), tree_hash(live_digests))
    made_out = not os.path.exists(out)
    work = tempfile.mkdtemp(prefix='bugatu-public-')
    try:
        # 2. the copied tree
        res = run(['git', 'archive', '--format=tar', skills_commit, SUBDIR], source)
        if res.returncode:
            raise RenderRefused('git archive failed: %s' % res.stderr.decode('utf-8', 'replace').strip()[:300])
        extract(res.stdout, work)
        tree = os.path.join(work, SUBDIR)
        scripts = os.path.join(tree, 'scripts')
        if not os.path.isfile(os.path.join(scripts, 'digest.py')):
            raise RenderRefused('commit %s has no %s/scripts/digest.py' % (skills_commit, SUBDIR))
        for sub in ('digests', 'state'):
            shutil.rmtree(os.path.join(tree, sub), ignore_errors=True)
        os.makedirs(os.path.join(tree, 'digests'))

        # 3. the filter (L4) and the removals (A2, A3)
        try:
            feeds = showcase.load_feeds(os.path.join(scripts, 'feeds.json'))
            clean = showcase.Filter(feeds)
            # the filter always drops the retired list, which matters here only if it holds a
            # private feed that old issues could name
            if clean.feeds() != {k: v for k, v in feeds.items() if 'retired_feeds' not in k} or any(
                    showcase.is_private(f) for f in feeds.get('retired_feeds') or []):
                raise RenderRefused('showcase.Filter would change feeds.json: a feed is marked private')
            copied, gone = {}, []
            for d in days:
                data = read_json(os.path.join(issues_dir, '%s.json' % d), 'the %s issue' % d)
                if clean.issue(data) != data:
                    raise RenderRefused('showcase.Filter would change the %s issue: it holds a private feed' % d)
                copied[d] = apply_removals(data, rem.get(d))
                for n, entry in enumerate(rem.get(d) or [], 1):
                    gone.extend(('removal %d for %s' % (n, d), s) for s in removed_forms(data, entry))
        except (showcase.ShowcaseConfigError, showcase.ShowcaseLeak) as err:
            raise RenderRefused('showcase.Filter stopped the render: %s' % err)
        # removals for days outside the range are looked for on the pages too
        for d in rem:
            if d not in copied:
                for n, entry in enumerate(rem[d], 1):
                    gone.extend(('removal %d for %s' % (n, d), s) for s in removed_forms({}, entry))
        for d, data in copied.items():
            write_json(os.path.join(tree, 'state', 'issues', '%s.json' % d), data)
        seen = {}
        seen_path = os.path.join(live_state, 'seen.json')
        if os.path.isfile(seen_path):
            seen = read_json(seen_path, 'seen.json')
            if not isinstance(seen, dict):
                raise RenderRefused('seen.json is not a JSON object')
            seen.pop('layer', None)
        write_json(os.path.join(tree, 'state', 'seen.json'), seen)

        # 4. the render, in the copy, as its own process (R1 to R3)
        res = run([sys.executable] + PYTHON_FLAGS + ['digest.py', '--rerender'], scripts, env=render_env(clone),
                  timeout=1800)
        said = (res.stdout + res.stderr).decode('utf-8', 'replace')
        if res.returncode:
            raise RenderRefused('the render failed (exit %d): %s' % (res.returncode,
                                                                    home_free(said.strip())[-800:]))
        for line in said.splitlines():
            if line.startswith(QUIET) or (line.startswith('report page ') and 'left off' in line):
                raise RenderRefused('the render lost its reports: %s' % home_free(line[:300]))
        if git(clone, 'rev-parse', 'origin/%s' % published.BRANCH) != reports_commit:
            raise RenderRefused('the reports clone moved during the render; render again')

        # 5. the expected pages only (P1, P2), with nothing removed left on them
        rendered = os.path.join(tree, 'digests')
        want = expected_pages(days, cves)
        missing = [p for p in want if not os.path.isfile(os.path.join(rendered, p))]
        if missing:
            raise RenderRefused('the render did not write %s' % ', '.join(missing))
        texts = {}
        for p in want:
            with io.open(os.path.join(rendered, p), encoding='utf-8') as f:
                texts[p] = f.read()
        for p, text in texts.items():
            for where, s in gone:
                if s in text or issue.e(s) in text:
                    raise RenderRefused('%s still carries what %s removes' % (p, where))
        left = sorted(set(os.path.relpath(os.path.join(r, n), rendered).replace(os.sep, '/')
                          for r, _, ns in os.walk(rendered) for n in ns) - set(want))
        if left:
            log('left out of the output: %s' % ', '.join(left))

        entries = [e for d in days for e in rem.get(d) or []]
        snap = {'skills_commit': skills_commit, 'gate_commit': gate_commit, 'reports_repo': published.REPO_URL,
                'reports_commit': reports_commit, 'rendered': date.today().isoformat(),
                'from': first, 'to': last, 'issues': days,
                'removed': {'sentences': sum(1 for e in entries if e.get('sentence') is not None),
                            'posts': sum(1 for e in entries if e.get('post'))}}
        os.makedirs(out, exist_ok=True)
        for p in want:
            dest = os.path.join(out, *p.split('/'))
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with io.open(dest, 'w', encoding='utf-8', newline='') as f:
                f.write(texts[p])
        # the workflow diagram, as committed, so the README can link it on the Pages site
        # (GitHub shows a docs/ HTML file as source); it links nowhere, so it needs no rewrite
        flow = os.path.join(tree, 'docs', WORKFLOW_PAGE)
        if not os.path.isfile(flow):
            raise RenderRefused('commit %s has no %s/docs/%s' % (skills_commit, SUBDIR, WORKFLOW_PAGE))
        shutil.copyfile(flow, os.path.join(out, WORKFLOW_PAGE))
        write_json(os.path.join(out, 'snapshot.json'), snap)

        # 6. the live state and pages are as they were, after every write (R1)
        if (tree_hash(live_state), tree_hash(live_digests)) != live_before:
            raise RenderRefused('the live state/ or digests/ changed during the render')
        log('rendered %d issue(s), %s to %s: %d pages into %s (skills %s, cve-reports %s)' % (
            len(days), days[0], days[-1], len(want), home_free(out), skills_commit[:12], reports_commit[:12]))
        return snap
    except BaseException:
        empty_out(out, made_out, log)
        raise
    finally:
        shutil.rmtree(work, ignore_errors=True)


def empty_out(out, made_out, log):
    """Leaves out as it was found: removed if this run made it, emptied otherwise. A file
    that cannot be removed is logged, never allowed to hide the refusal."""
    if not os.path.isdir(out):
        return
    targets = [out] if made_out else [os.path.join(out, n) for n in os.listdir(out)]
    for p in targets:
        try:
            shutil.rmtree(p) if os.path.isdir(p) else os.remove(p)
        except OSError as err:
            log('could not remove %s from the refused output (%s); delete it by hand'
                % (home_free(p), type(err).__name__))


def main(argv=None):
    ap = argparse.ArgumentParser(description='Render the Bugatu public showcase pages from a copy of the saved issues.')
    ap.add_argument('--from', dest='first', default=DEFAULT_FROM, help='first issue date (default %(default)s)')
    ap.add_argument('--to', dest='last', default=DEFAULT_TO, help='last issue date (default %(default)s)')
    ap.add_argument('--reports-clone', required=True, help='a clone of the public cve-reports repo')
    ap.add_argument('--removals', help='the review removals file (JSON), kept private')
    ap.add_argument('--out', required=True, help='an empty or new folder for the pages')
    ap.add_argument('--commit', default='HEAD', help='the skills commit to render with (default HEAD)')
    ap.add_argument('--source', default=os.path.dirname(TMD), help='the skills checkout (default this one)')
    ap.add_argument('--state', default=os.path.join(TMD, 'state'), help="the live run's state folder")
    ap.add_argument('--digests', default=os.path.join(TMD, 'digests'), help="the live run's pages folder")
    args = ap.parse_args(argv)
    try:
        build(args.source, args.commit, args.state, args.digests, args.first, args.last, args.reports_clone,
              args.removals, args.out)
    except RenderRefused as err:
        print('refused: %s' % home_free(str(err)), file=sys.stderr)
        return 2
    except Exception as err:  # noqa: BLE001  (an unexpected failure is a refusal, never a pass)
        print('refused: %s: %s' % (type(err).__name__, home_free(str(err))), file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
