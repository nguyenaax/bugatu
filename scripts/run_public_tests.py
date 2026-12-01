"""Run every test suite that ships with Bugatu's public code, and exit 1 if any fails.

    python scripts/run_public_tests.py

The suites are the scripts/test_*.py files on the ship list (public_manifest.json), so a
suite kept private is never looked for. Each runs as its own process from scripts/, and
every suite runs even after one fails, so a single run shows all of them. The suites need
no network, no saved state/ and no research folder: a check that reads the private run's
saved data, or this repo's git history, prints 'skip' with its reason and passes.

Tested on Python 3.14; needs tzdata (pip install -r scripts/requirements.txt); the
optional google-genai package is only for live AI drafting and is not needed here.
"""
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))


def suites():
    """The shipped test files, by name, in the order they run."""
    with open(os.path.join(HERE, 'public_manifest.json'), encoding='utf-8') as f:
        ship = json.load(f)['ship']
    return sorted(p.split('/', 1)[1] for p in ship
                  if p.startswith('scripts/test_') and p.endswith('.py') and '/' not in p.split('/', 1)[1])


# a suite that runs longer than this is stopped and counted as failed, so one hung suite
# cannot hang the run; the slowest takes a few minutes
TIMEOUT = 1800


def main(names=None, here=HERE):
    """Run each suite (the shipped ones unless names is given) from here; 1 if any failed,
    was missing or ran out of time, or if there was nothing to run."""
    results = []
    for name in suites() if names is None else names:
        if not os.path.isfile(os.path.join(here, name)):
            print('MISSING  %s: on the ship list but not in scripts/' % name, flush=True)
            results.append((name, 'MISSING', 0))
            continue
        print('\n===== %s' % name, flush=True)
        start = time.time()
        try:
            code = subprocess.run([sys.executable, name], cwd=here, timeout=TIMEOUT).returncode
            outcome = 'passed' if code == 0 else 'FAILED (exit %d)' % code
        except subprocess.TimeoutExpired:
            outcome = 'FAILED (over %d s)' % TIMEOUT
        results.append((name, outcome, time.time() - start))
    print('\n===== Summary')
    for name, outcome, secs in results:
        print('%-28s %s  (%.0fs)' % (name, outcome, secs))
    failed = [r for r in results if r[1] != 'passed']
    print('\n%d suites ran, %d failed' % (len(results), len(failed)))
    return 1 if failed or not results else 0


if __name__ == '__main__':
    sys.exit(main())
