# -*- coding: utf-8 -*-
"""The export of the Bugatu public showcase: builds the public repo's files in a new,
empty folder from one skills commit and one render of the pages. Spec: the Bugatu public
showcase spec, sections 3.6 (A4), 3.8 (F1 to F3) and 3.9 (D1).

It reads and checks every input before it writes anything, and a failure after writing
starts empties what it wrote, so a refusal leaves the output folder as it found it:
1. the output folder must be new or empty, and outside the render folder and the source
   checkout; the render folder must hold exactly the files a render writes for the issues
   its snapshot.json names, and no link, and only those files are copied;
2. the render folder's snapshot.json must name the same full commit as --commit, so the
   code and the pages come from one commit;
3. the ship list (scripts/public_manifest.json) is read at that commit; every file git
   tracks under threat-media-digest/ there must match exactly one entry, and each file it
   marks ship is taken from that commit as git stores it;
4. the sample card must be a whole PNG with only image and colour chunks (no text or
   EXIF chunk that could carry a name or a path), and it replaces the shipped one;
   every ship path must be a plain relative path, outside .github/ and site/;
5. the counts file's text must name the same removed sentence and post counts as
   snapshot.json, and the README's three export placeholders (the render date, the
   snapshot file's place and the removal counts) must all be there to fill.
Then it writes the ship files, copies the render folder to site/, and writes LICENSE,
the Pages workflow that serves site/ as it is, and a .gitignore for a run from a clone.

    python public_export.py --render <render folder> --card <card png>
        --counts <counts json> --out <folder> [--commit HEAD] [--source <skills checkout>]

The counts file, kept private beside the removals file, holds one line of README text:

    {"text": "11 of the 258 AI-drafted sentences and 1 of the 597 posts were removed"}

Then run the gates over the output folder (public_checks.py) and the shipped tests in a
fresh clone of it (run_public_tests.py).
"""
import argparse, json, os, re, shutil, subprocess, sys
from datetime import date

HERE = os.path.dirname(os.path.abspath(__file__))
TMD = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from public_render import WORKFLOW_PAGE, empty_out, expected_pages, home_free  # noqa: E402

SUBDIR = 'threat-media-digest'
CARD = 'assets/sample-card-2026-10-31.png'
PNG_MAGIC = b'\x89PNG\r\n\x1a\n'
# image data and colour chunks only: text, EXIF and other chunks can carry a name or a path
PNG_CHUNKS = {b'IHDR', b'PLTE', b'IDAT', b'IEND', b'tRNS', b'pHYs', b'sRGB', b'gAMA', b'cHRM'}
REPORT_PAGE = re.compile(r'^reports/(CVE-\d{4}-\d{4,})\.html$', re.ASCII)
MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October',
          'November', 'December']
DATE_PLACE = '(render date added at export)'
SNAPSHOT_PLACE = ('named in `snapshot.json`', 'named in `site/snapshot.json`')
COUNTS_PLACES = ('(counts added at export)', '(counts added at\nexport)')   # the README may wrap it
COUNTS_FORM = re.compile(r'^(\d+) of the ([\d,]+) AI-drafted sentences? and (\d+) of the ([\d,]+) posts? '
                         r'(?:was|were) removed$', re.ASCII)
RENDER_DATE = re.compile(r'^\d{4}-\d{2}-\d{2}$', re.ASCII)

LICENSE = '''MIT License

Copyright (c) 2026 nguyenaax

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
'''

PAGES_WORKFLOW = '''# Serves the snapshot in site/ as it is, on GitHub Pages. Nothing is built.
name: Pages

on:
  push:
    branches: [main]
  workflow_dispatch:

permissions:
  contents: read
  pages: write
  id-token: write

concurrency:
  group: pages
  cancel-in-progress: false

jobs:
  deploy:
    runs-on: ubuntu-latest
    environment:
      name: github-pages
      url: ${{ steps.deployment.outputs.page_url }}
    steps:
      # each action pinned to the full commit its tag named on 2026-12-01
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262  # v4
        with:
          persist-credentials: false
      - uses: actions/configure-pages@983d7736d9b0ae728b81ab479565c72886d7745b  # v5
      - uses: actions/upload-pages-artifact@56afc609e74202658d3ffba0e8f6dda462b719fa  # v3
        with:
          path: site
      - id: deployment
        uses: actions/deploy-pages@d6db90164ac5ed86f2b6aed7e0febac5b3c0c03e  # v4
'''

# a run from a clone writes state/ and digests/ here; never commit them, or a key file
GITIGNORE = '__pycache__/\n*.pyc\nvenv/\n.venv/\nstate/\ndigests/\ntriage/\ndesk/\n.env\n.env.*\n'

WRITTEN = {'LICENSE': LICENSE, '.github/workflows/pages.yml': PAGES_WORKFLOW, '.gitignore': GITIGNORE}


class ExportRefused(RuntimeError):
    """The export stopped before writing anything, for the reason given."""


def git(source, *args):
    res = subprocess.run(['git'] + list(args), cwd=source, capture_output=True)
    if res.returncode:
        raise ExportRefused('git %s failed: %s' % (' '.join(args[:2]), res.stderr.decode('utf-8', 'replace').strip()))
    return res.stdout


def on(path, entries):
    """True when a ship list entry covers path: an entry ending in / covers its folder."""
    return any(path.startswith(e) if e.endswith('/') else path == e for e in entries)


WINDOWS_RESERVED = {'con', 'prn', 'aux', 'nul'} | {'%s%d' % (d, n) for d in ('com', 'lpt') for n in range(1, 10)}
SHORT_NAME = re.compile(r'~\d', re.ASCII)   # an 8.3 short name such as GITHUB~1 aliases a long one


def safe_path(path):
    """True for a / path whose every part is a plain name Windows writes as given: no empty,
    . or .. part, none of \\ : < > " | ? * or a control character, no part ending in a dot
    or space (which Windows strips), no reserved device name, and no 8.3 short-name part."""
    for p in path.split('/'):
        if p in ('', '.', '..') or p.endswith(('.', ' ')) or SHORT_NAME.search(p):
            return False
        if any(c in '\\:<>"|?*' or ord(c) < 32 for c in p):
            return False
        if p.split('.')[0].casefold() in WINDOWS_RESERVED:
            return False
    return True


def png_problem(data):
    """None for a whole PNG holding only image and colour chunks, else what is wrong."""
    if not data.startswith(PNG_MAGIC):
        return 'is not a PNG image'
    i, seen = len(PNG_MAGIC), []
    while i + 8 <= len(data):
        size = int.from_bytes(data[i:i + 4], 'big')
        kind = data[i + 4:i + 8]
        if i + 12 + size > len(data):
            return 'is cut short inside its %r chunk' % kind.decode('latin-1')
        if kind not in PNG_CHUNKS:
            return 'holds a %r chunk, which can carry text; save it without metadata' % kind.decode('latin-1')
        seen.append(kind)
        i += 12 + size
        if kind == b'IEND':
            break
    if not seen or seen[0] != b'IHDR' or seen[-1] != b'IEND':
        return 'is not a whole PNG image'
    if i != len(data):
        return 'has bytes after its end'
    return None


def render_files(render, snap):
    """The render folder's files as / paths, once they are exactly what public_render writes
    for the issues snapshot.json names: each issue's pages, the week pages, weekly.html,
    index.html, the report pages, the workflow page and snapshot.json. Refuses any other
    file (a removals or counts file left there would otherwise go public) and any link."""
    if os.name == 'nt' and not hasattr(os.path, 'isjunction'):
        raise ExportRefused('this Python cannot see Windows junctions; run the export with Python 3.12 or later')
    got = []
    for root, dirs, names in os.walk(render):
        for n in dirs + names:
            p = os.path.join(root, n)
            if os.path.islink(p) or getattr(os.path, 'isjunction', lambda _: False)(p):
                raise ExportRefused('the render folder holds a link: %s' % os.path.relpath(p, render))
        got += [os.path.relpath(os.path.join(root, n), render).replace(os.sep, '/') for n in names]
    issues = snap.get('issues')
    if not isinstance(issues, list) or not issues or not all(isinstance(d, str) and RENDER_DATE.match(d)
                                                              for d in issues):
        raise ExportRefused('snapshot.json lists no issue dates')
    cves = {m.group(1) for m in (REPORT_PAGE.match(p) for p in got) if m}
    want = set(expected_pages(issues, cves)) | {'snapshot.json'}
    # renders before the workflow page joined them (Dec 2) have none; any render may hold it
    extra, missing = sorted(set(got) - want - {WORKFLOW_PAGE}), sorted(want - set(got))
    if extra:
        raise ExportRefused('the render folder holds files a render does not write: %s' % ', '.join(extra[:5]))
    if missing:
        raise ExportRefused('the render folder is missing %s' % ', '.join(missing[:5]))
    return sorted(got)


def fill_readme(text, rendered, counts_text):
    """The README with its three export placeholders filled. Refuses one that is missing,
    and any placeholder left after the fill."""
    try:
        if not RENDER_DATE.match(rendered):
            raise ValueError(rendered)
        day = date.fromisoformat(rendered)
    except (ValueError, TypeError):
        raise ExportRefused('snapshot.json has no render date in YYYY-MM-DD form: %r' % (rendered,))
    date_text = '%s %d, %d' % (MONTHS[day.month - 1], day.day, day.year)
    counts_place = COUNTS_PLACES[0] if COUNTS_PLACES[0] in text else COUNTS_PLACES[1]
    for old, new in ((DATE_PLACE, date_text), SNAPSHOT_PLACE, (counts_place, counts_text)):
        if old not in text:
            raise ExportRefused('README has no %r to fill' % old)
        text = text.replace(old, new)
    if 'added at export' in text or 'added at\nexport' in text:
        raise ExportRefused('a README placeholder is left')
    return text


def counts_line(counts_path, snap):
    """The counts file's README text, once its two numbers match snapshot.json's removed
    counts."""
    try:
        with open(counts_path, encoding='utf-8-sig') as f:   # a PowerShell-written file starts with a BOM
            text = json.load(f).get('text')
    except (OSError, ValueError, AttributeError) as err:
        raise ExportRefused('the counts file cannot be read as a JSON object: %s' % type(err).__name__)
    if not isinstance(text, str):
        raise ExportRefused('the counts file has no "text" string')
    found = COUNTS_FORM.match(text.strip())
    if not found:
        raise ExportRefused('the counts text is not in the form "N of the T AI-drafted sentences and M of the '
                            'T posts were removed"')
    n_sent, t_sent, n_post, t_post = (int(g.replace(',', '')) for g in found.groups())
    if n_sent > t_sent or n_post > t_post:
        raise ExportRefused('the counts text removes more than there were')
    removed = snap.get('removed')
    if not isinstance(removed, dict):
        raise ExportRefused('snapshot.json has no removed counts')
    got = (n_sent, n_post)
    want = (removed.get('sentences'), removed.get('posts'))
    if got != want:
        raise ExportRefused('the counts text says %d sentences and %d posts were removed, snapshot.json says %s and %s'
                            % (got + want))
    return text.strip()


def plan(source, commit, render, card, counts):
    """Reads and checks every input and returns (full commit, render date, {path: bytes})
    for every file the export writes outside site/. Writes nothing."""
    snap_path = os.path.join(render, 'snapshot.json')
    try:
        with open(snap_path, encoding='utf-8-sig') as f:
            snap = json.load(f)
    except (OSError, ValueError) as err:
        raise ExportRefused('the render folder has no readable snapshot.json (%s)' % type(err).__name__)
    if not isinstance(snap, dict):
        raise ExportRefused('snapshot.json is not a JSON object')
    if not commit or commit.startswith('-'):
        raise ExportRefused('--commit must name a commit, not %r' % commit)
    full = git(source, 'rev-parse', '--verify', '--end-of-options', '%s^{commit}' % commit).decode('ascii').strip()
    if snap.get('skills_commit') != full:
        raise ExportRefused('the render came from %s, not %s' % (snap.get('skills_commit'), full))

    try:
        man = json.loads(git(source, 'show', '%s:%s/scripts/public_manifest.json' % (full, SUBDIR)).decode('utf-8'))
        ship_entries, private_entries = man['ship'], man['private']
    except (ValueError, KeyError, TypeError) as err:
        raise ExportRefused('the ship list at %s cannot be read (%s)' % (full[:12], type(err).__name__))
    tracked = []
    for entry in git(source, 'ls-tree', '-r', '--full-tree', '-z', full, '--', SUBDIR + '/').decode('utf-8').split('\0'):
        if not entry:
            continue
        meta, path = entry.split('\t', 1)
        mode = meta.split(' ')[0]
        if mode not in ('100644', '100755'):
            # a link would ship as a file holding its target's path, a submodule as nothing
            raise ExportRefused('at %s %s is not a plain file (mode %s)' % (full[:12], path, mode))
        tracked.append(path[len(SUBDIR) + 1:])
    if not tracked:
        raise ExportRefused('commit %s tracks nothing under %s/' % (full[:12], SUBDIR))
    # every tracked file on exactly one list, as test_public_render's F3 check asks of the
    # working tree: a file on neither would be left out of the export without a word
    unmarked = [p for p in tracked if on(p, ship_entries) + on(p, private_entries) != 1]
    if unmarked:
        raise ExportRefused('at %s these tracked files match no ship list entry, or both lists: %s'
                            % (full[:12], ', '.join(unmarked[:10])))
    ship = [p for p in tracked if on(p, ship_entries)]
    for need in ('README.md', CARD):
        if need not in ship:
            raise ExportRefused('the ship list at %s does not ship %s' % (full[:12], need))
    bad = [p for p in ship if not safe_path(p)]
    if bad:
        raise ExportRefused('the ship list ships paths that are not safe to write: %s' % ', '.join(bad[:10]))
    written = {w.casefold() for w in WRITTEN}
    clash = [p for p in ship if p.casefold() in written or p.casefold().startswith(('site/', '.github/'))]
    if clash:
        raise ExportRefused('the ship list ships files the export writes itself: %s' % ', '.join(clash))
    if len({p.casefold() for p in ship}) != len(ship):
        raise ExportRefused('the ship list ships two paths that differ only in case')
    files = {p: git(source, 'show', '%s:%s/%s' % (full, SUBDIR, p)) for p in ship}

    try:
        with open(card, 'rb') as f:
            card_bytes = f.read()
    except OSError as err:
        raise ExportRefused('the card cannot be read (%s)' % type(err).__name__)
    problem = png_problem(card_bytes)
    if problem:
        raise ExportRefused('the card %s' % problem)
    files[CARD] = card_bytes
    site = render_files(render, snap)

    readme = fill_readme(files['README.md'].decode('utf-8'), str(snap.get('rendered') or ''),
                         counts_line(counts, snap))
    files['README.md'] = readme.encode('utf-8')
    for p, text in WRITTEN.items():
        files[p] = text.encode('utf-8')
    return full, snap.get('rendered'), files, site


def export(source, commit, render, card, counts, out, log=print):
    """Builds the public repo's files in out. Returns {'commit', 'files', 'site_files'}."""
    if os.path.exists(out) and (not os.path.isdir(out) or os.listdir(out)):
        raise ExportRefused('%s already has files' % out)
    if not os.path.isdir(render):
        raise ExportRefused('the render folder %s does not exist' % render)
    real_out = os.path.realpath(out)
    for name, folder in (('render folder', render), ('source checkout', source)):
        try:
            under = os.path.commonpath([os.path.realpath(folder), real_out]) == os.path.realpath(folder)
        except ValueError:  # another drive
            under = False
        if under:
            # inside the render, the copy to site/ would copy itself; inside the source, the
            # next render would refuse the tree as dirty
            raise ExportRefused('the output folder is inside the %s; choose a folder outside it' % name)
    full, rendered, files, site = plan(source, commit, render, card, counts)
    made_out = not os.path.exists(out)
    try:
        os.makedirs(out, exist_ok=True)
        real_out = os.path.realpath(out)
        writes = [(p, os.path.join(out, *p.split('/'))) for p in sorted(files)]
        writes += [('site/' + p, os.path.join(out, 'site', *p.split('/'))) for p in site]
        for p, full_path in writes:
            if os.path.commonpath([real_out, os.path.realpath(full_path)]) != real_out:
                raise ExportRefused('%s would be written outside the output folder' % p)
            os.makedirs(os.path.dirname(full_path), exist_ok=True)
            # every file is new: a second write to one file (two names for it, such as a short
            # name) fails here and the cleanup below empties the folder
            if os.path.lexists(full_path):
                raise ExportRefused('%s would overwrite a file this export already wrote' % p)
            if p.startswith('site/'):
                shutil.copyfile(os.path.join(render, *p[len('site/'):].split('/')), full_path)
            else:
                with open(full_path, 'xb') as f:
                    f.write(files[p])
    except BaseException:
        empty_out(out, made_out, log)
        raise
    site_files = len(site)
    log('exported %d files and %d site files from %s (rendered %s) into %s'
        % (len(files), site_files, full[:12], rendered, out))
    return {'commit': full, 'files': sorted(files), 'site_files': site_files}


def main(argv=None):
    ap = argparse.ArgumentParser(description='Build the Bugatu public showcase repo files in an empty folder.')
    ap.add_argument('--render', required=True, help='the folder public_render.py wrote')
    ap.add_argument('--card', required=True, help='the sample card image (PNG)')
    ap.add_argument('--counts', required=True, help='the removal counts file (JSON), kept private')
    ap.add_argument('--out', required=True, help='a new or empty folder for the repo files')
    ap.add_argument('--commit', default='HEAD', help='the skills commit that rendered the pages (default HEAD)')
    ap.add_argument('--source', default=os.path.dirname(TMD), help='the skills checkout (default this one)')
    args = ap.parse_args(argv)
    try:
        export(args.source, args.commit, args.render, args.card, args.counts, args.out,
               log=lambda m: print(home_free(m)))
    except ExportRefused as err:
        print('refused: %s' % home_free(str(err)), file=sys.stderr)
        return 2
    except Exception as err:  # noqa: BLE001  (an unexpected failure is a refusal, never a pass)
        print('refused: %s: %s' % (type(err).__name__, home_free(str(err))), file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
