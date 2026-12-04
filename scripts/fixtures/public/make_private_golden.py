# -*- coding: utf-8 -*-
"""Writes private_golden.html: what the private render (issue.PUBLIC off) printed for
lane.json before the public mode existed, from master 314b373, rerun on 2026-12-01 for
the deliberate changes since: the drop line's 'failed the automatic source check' and
overflow-wrap on headline links. The light theme's token block was swapped for the
toned-down light theme (2026-12-01, CSS only; test_public_mode's fresh render matches it).
Names P4 added one CSS line for the name-conflict label (2026-12-01, CSS only). The
social feeds UI review's two fixes (2026-12-02): a Sources row wraps so a long state drops
below its name, with room and an indent on a row marked long (CSS), and the platform mark
lost its aria-label. test_public_mode.py
checks the private render still prints exactly this. Rerun it only when a deliberate
change to the private pages lands, and say so in that change.

    python fixtures/public/make_private_golden.py
"""
import io, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
import issue  # noqa: E402

with io.open(os.path.join(HERE, 'lane.json'), encoding='utf-8') as f:
    lane = json.load(f)
body = '\n'.join(issue.lane_body(lane))
out = issue.page('golden', body)
with io.open(os.path.join(HERE, 'private_golden.html'), 'w', encoding='utf-8', newline='\n') as f:
    f.write(out)
print('wrote private_golden.html, %d characters' % len(out))
