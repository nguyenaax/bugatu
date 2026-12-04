# How Bugatu works

The engineering detail behind [the README](../README.md): how to run it, where state
lives, and every rule the digest applies, with the real cases that shaped them.
For the whole daily run on one page, open
[the workflow page](https://nguyenaax.github.io/bugatu/bugatu-workflow.html) on the
snapshot site, or [bugatu-workflow.html](bugatu-workflow.html) here in a browser: a
flow diagram drawn from this file and the README as of 2026-11-19 and updated for the
5 PM run on 2026-11-23 (see The afternoon update below).

'The analyst' in this file is the author, who built Bugatu and reads it every day.

Some sections describe parts that run only on the analyst's own computer: the research
layer and the desk, the update queue and `--leads`, and the boundary with the CVE
skills. Their code ships, but they stay off without the analyst's private research
folder, which is not in the public repo. Each section says so.

## Running it

From the folder that holds `scripts/`: the root of the public repo, or
`threat-media-digest` in the private one. `python` below is a Python 3 virtual
environment's interpreter. In a clone of the public repo, `python scripts/run_public_tests.py`
runs every shipped test suite offline.

    python scripts/digest.py --days 7
    python scripts/digest.py --triage-list   # ids only
    python scripts/digest.py --no-save       # digests/preview.html, nothing saved
    python scripts/digest.py --no-summary    # no model call, even with a key set
    python scripts/digest.py --rerender      # rewrite saved issues' pages, nothing fetched
    python scripts/digest.py --refresh-pages # the newest issue's pages and the report pages, nothing fetched
    python scripts/digest.py --replay        # remake saved issues under today's rules
    python scripts/digest.py --replay 2026-11-03 --no-summary   # from that day, no model call
    python scripts/digest.py --replay 2026-11-23 --regroup      # and regroup that day by AI again
    python scripts/digest.py --priority      # the newest issue's shadow priority marker
    python scripts/digest.py --profile scripts/profiles/managed-security-provider.json
    python scripts/digest.py --update-queue  # research behind the coverage (research layer on; private run only)
    python scripts/digest.py --leads CVE-2026-90436           # its items since the research capture (private run only)
    python scripts/digest.py --leads CVE-2026-90436 --urls    # research-team pages only (private run only)
    python scripts/digest.py --no-lookups    # skip the scorecard's CVE record and WordPress.org lookups
    python scripts/test_digest.py            # offline checks, no network
    python scripts/test_scorecard.py         # the scorecard's offline checks
    python scripts/test_research.py          # the research layer's offline checks
    python scripts/test_showcase.py          # the showcase filter; also the saved issues when state/ exists
    python scripts/test_afternoon_pr1.py     # whole-file writes, the run lock, the date flip, the run log
    python scripts/test_afternoon_pr2.py     # the afternoon update as data, its backups and replay
    python scripts/test_afternoon_pr3.py     # the switch-over, the marks on the pages, the desk

Output lands in `digests/` (the issue, its Left out page, the week's page
`week-YYYY-MM-DD.html` named for its Sunday, `weekly.html` as a copy of the newest
week's, and `index.html`); state
lives in `state/seen.json`, `state/stories.json`, `state/names.json` (the names
register, see Order and state under Stories), `state/issues/` and
`state/usage.jsonl` (the model spend, see Cost under the AI summary). Neither the state
nor the HTML pages are in git (`.gitignore`): each run writes them into the checkout,
and a fresh clone starts with no state, so its first run treats every item as new. The
public repo's `site/` folder is a rendered snapshot of those pages, not a run's output
folder.

The digest reads Eastern time (the date flip below, and the times in its messages)
through Python's `zoneinfo`, which needs the IANA time zone database. Windows has none
of its own, so install the `tzdata` package in the venv once, pinned with its hashes
(since 2026-11-18; the GitHub Tests check installs it the same way):

    python -m pip install --require-hashes -r scripts/requirements-lock.txt

Without it a run still goes ahead and warns, but its date-flip check counts every run
from 00:00 to 05:00 UTC as after the flip, which covers the flip in winter and in
summer, and it prints UTC times where it would print Eastern ones.

For the daily runs, register a Windows scheduled task in PowerShell. It runs at 9:00 AM
(7:00 AM until 2026-10-30, moved so the morning's US coverage makes that day's issue)
and, once its second trigger is added (below), again at 5:00 PM, with no arguments, so
each run picks up what is new since the previous one, and a missed day is caught up on
the next run: seen-state, not the clock, decides what is new.

The first run of a day makes the day's issue. Since 2026-11-23 any later saving run that day, by the 5 PM trigger or by hand, updates that
issue in place (see The afternoon update): the code decides from the saved issue, not
from which trigger fired, since both triggers share one action and Task Scheduler tells
the program nothing about which started it. A later run with nothing new writes nothing
and logs itself as `nothing new`. A later run turned away, or one on a day whose issue
was saved without `inputs` (before 2026-11-02), writes nothing, `seen.json` included,
and its new items wait for the next day's issue; its log entry waits in
`state/runs-pending.jsonl` (see the run log below). `--all` on a day with an issue is
turned away too, since it would add the morning's items again. Until 2026-11-23 there
was one issue per day: every second run the same day was turned away. A missed 5 PM run
that starts when the computer wakes the next morning, before 9 AM, makes that day's
first edition, and the 9 AM run then updates it.

`--no-save` on a day with an issue builds the update in memory and writes only
`digests/preview.html`, marks included: no backup, no lookup refresh, no usage line and
no run log entry. With nothing new, the preview is the issue as published.
`--no-save --all` still previews a whole fetch as a first run would. A preview takes no
lock, so after the date flip it previews tomorrow's first edition, and says so, where a
saving run would write nothing; and since 2026-11-23 no preview refreshes the lookup
cache. A 5 PM run turned away because another run holds the lock (a hand `--replay`,
say) leaves only its run log entry, and no note on the Desktop, which the lock leaves
only for the morning run: its items reach the next morning's issue.

The issue is named for the UTC date, which turns over at 7 PM ET in winter and 8 PM ET
in summer: a run started after that date flip, before midnight ET, would make
tomorrow's issue out of tonight's few items. So it writes nothing, logs itself as
turned away 'after the date flip', with the Eastern time and the issue date it would
have used, and its items wait for the next morning's run (since 2026-11-18). The 9:00
AM run, at 13:00 or 14:00 UTC, never meets it.

    $root = (Get-Location).Path                    # run from the folder that holds scripts/
    $python = (Get-Command pythonw.exe).Source      # with the venv active: its pythonw.exe
    $script = '"' + $root + '\scripts\digest.py"'
    $action = New-ScheduledTaskAction -Execute $python -Argument $script -WorkingDirectory $root
    $trigger = New-ScheduledTaskTrigger -Daily -At 9:00AM
    $trigger.StartBoundary = (Get-Date 9:00AM).ToString('s')
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 15)
    Register-ScheduledTask -TaskName "Threat media digest" -Action $action -Trigger $trigger -Settings $settings

The second line matters. `New-ScheduledTaskTrigger` stores the start as a UTC time
(`2026-11-01T14:00:00Z`), so the task keeps that UTC hour and moves by an hour when
daylight saving time starts or ends: the 2026-11-01 run went at 8:00 AM. Writing the
start back as a local time with no offset (`2026-11-01T09:00:00`) keeps it at 9:00 AM
all year.

Move an existing task's time, or fix one registered without that line, from an
administrator PowerShell once the task runs whether the user is logged on or not:

    $task = Get-ScheduledTask -TaskName "Threat media digest"
    $task.Triggers[0].StartBoundary = (Get-Date 9:00AM).ToString('s')
    Set-ScheduledTask -InputObject $task

`(Get-ScheduledTask -TaskName "Threat media digest").Triggers[0].StartBoundary` should
show no `Z` or offset at the end. Remove it with `Unregister-ScheduledTask -TaskName "Threat media digest"`.

**The 5 PM trigger.** Add it to the same task from an administrator PowerShell. The
first line saves the task as it stands; the new trigger's start is written back as a
local time with no offset, for the reason above, and dated tomorrow, so it cannot start
this afternoon (a hand run covers today); the task's triggers are passed back unchanged,
so the 9 AM trigger and the task's logon stay as they are:

    Export-ScheduledTask -TaskName "Threat media digest" | Out-File "$env:TEMP\digest-task-before-5pm.xml" -Encoding unicode
    $task = Get-ScheduledTask -TaskName "Threat media digest"
    $pm = New-ScheduledTaskTrigger -Daily -At 5:00PM
    $pm.StartBoundary = (Get-Date 5:00PM).AddDays(1).ToString('s')
    $task.Triggers = @($task.Triggers) + $pm
    Set-ScheduledTask -InputObject $task

Check it:

    $t = Get-ScheduledTask -TaskName "Threat media digest"
    $t.Triggers | Format-Table StartBoundary, DaysInterval, Enabled
    $t.Principal | Format-Table UserId, LogonType

It should show two triggers, the 9:00 AM one and tomorrow's date followed by
`T17:00:00`, neither ending in `Z` or an offset, and the logon type unchanged. If the
second ends in an offset, run
`$t.Triggers[1].StartBoundary = (Get-Date 5:00PM).AddDays(1).ToString('s'); Set-ScheduledTask -InputObject $t`.
If `Set-ScheduledTask` refuses the two triggers, try
`Set-ScheduledTask -TaskName "Threat media digest" -Trigger $task.Triggers[0], $pm`. To
take the 5 PM run away again, keeping every other trigger:
`$t.Triggers = @($t.Triggers | Where-Object { $_.StartBoundary -notlike '*T17:00:00' }); Set-ScheduledTask -InputObject $t`.
The run log's `kind` and time, and Task Scheduler's history, show which run was which.

**The run log.** Each run is logged under `runs` in `state/seen.json`, failed feeds
included. Since 2026-11-18 each entry says its `kind`: `first` for the run that made the
day's issue, `update` and `nothing new` for a later run (since 2026-11-23, see The
afternoon update), `turned away` with its `reason` (another run in progress, the date
flip, the layer check under The research layer, `--all` on a day with an issue, an
issue saved without inputs, or, until 2026-11-23, an issue already made today), or `failed`
with its `reason` for a run that failed before its write was done, lost its lock, or
stopped partway through its write. A `--replay`, `--rerender` or `--refresh-pages`
turned away or failed also carries its `mode` (the option, such as `--refresh-pages`). A run that read the feeds records the KEV catalog file it
downloaded as `kev_release`: CISA's `dateReleased` and `catalogVersion`, or null when
the KEV feed failed. A run that took over a stale lock, or finished a stopped run's
write, says so in its entry. A saving run whose research layer failed to load records
the error as `layer_error`, since the scheduled run prints nowhere (see The research
layer). The log keeps the newest 120 runs (50 until then). A run
that writes nothing must leave `seen.json` as it was, so its entry goes to
`state/runs-pending.jsonl` instead, one JSON line per run, and the next daily run that
saves an issue moves those entries into `runs`, in time order and each once, then
removes the file. A replay saves `seen.json` too but leaves the file for that run.

**Backup.** Since `state/` is not in git, a run's record otherwise exists only in the
checkout. When the `DIGEST_BACKUP_DIR` environment variable names a folder, every run
that saves an issue then copies all of `state/issues/`, `stories.json`, `seen.json`,
since 2026-11-17 `usage.jsonl` and since the names build (P3) `names.json` there, overwriting the previous copy (added 2026-10-31). Set it as a user environment
variable so the scheduled task sees it, like `GEMINI_API_KEY`. A failed copy never fails
the run: it is printed and logged as `backup_error` on that run in `seen.json`. The
offline checks clear the variable, so they never write test state into the real backup.
An afternoon update also copies what it may replace to its own
`state/backups/update-<date-time>/` before it writes, and to that folder's `backups/`
subfolder when the variable is set (see The afternoon update), since the copy above is
overwritten by the update's own issue.

**Whole-file writes** (since 2026-11-18). Every file a run saves is written whole: into
a temp file beside it (`<name>.tmp-<pid>`), flushed and forced to disk, then renamed
over the old one, so a crash, a power cut or the task's 15-minute cap leaves the old
file or the new one, never part of one. Until then each file was written in place. A
rename Windows refuses because another program has the file open (a virus scanner, a
sync tool) is tried ten times, with a pause that grows from 0.1 to 0.9 seconds, about 5
seconds in all. The daily run saves the issue, the pages it rewrites, `stories.json`,
`names.json` and `seen.json` as one: every temp file first, then a journal, `state/commit.journal.json`,
listing each temp file with the file it replaces and the SHA-256 of its bytes, then the
renames in that order, `seen.json` last, since replacing it is what marks the items as
used. A run stopped between two renames leaves the journal, and the next run finishes
the renames before it reads any state and logs 'finished an interrupted write', naming
the backup folder when the write was a replay's; if it cannot, it writes nothing and
names the journal. A temp file that is gone counts as renamed only when its target
holds the bytes the journal recorded; otherwise the write cannot be finished, rather
than leave an old issue under a `seen.json` that marks its items as used. A report page
no longer published that cannot be removed (held open, read-only) is logged and left,
and the next run tries again. The journal is read back from disk, so the run that
finishes it renames and removes only files inside `state/` and `digests/`, each temp
file named for its target; a journal that names anything else is refused, and the run
writes nothing. Temp files left by a run stopped before its journal are deleted once
they are 30 minutes old, so a takeover never deletes the files of a run still writing.
`--rerender`, `--refresh-pages` and each day of a `--replay` write their pages the same way.
`usage.jsonl` and the pending run log are appended to (the pending log in ASCII, and a
line spoiled by a damaged byte is skipped), and the desk, in the analysis folder, is
written after the commit, as before.

**The run lock** (since 2026-11-18). A run that may write (the daily run, `--replay`,
`--rerender`, `--refresh-pages`) holds `state/run.lock` from start to end; the file holds its process ID,
start time and kind. A run that finds a lock under 30 minutes old, held by a process
that is still running, is turned away with 'another run in progress' and writes
nothing, so a hand run started during the scheduled one cannot interleave with it. A
lock whose process is no longer running (a hand run closed or killed) is taken over at
once, so it never costs the 9:00 AM issue; Windows is asked through `OpenProcess` and
`GetExitCodeProcess`, never `os.kill`, which on Windows ends the process. A lock dated
more than 5 minutes ahead of the run's clock is taken over too. Thirty minutes is twice
the task's 15-minute cap, so an older lock was left by a stopped run: it is taken over
as well. Each takeover is noted in the run's log entry ('took over a lock left at' and
its Eastern time, and why). A run removes only its own lock, and it checks the lock is
still its own just before it writes: a run whose lock another run took over writes
nothing and is logged as failed, 'lost the lock'. `--no-save`, `--triage-list` and
`--watchlist` save nothing and take no lock.

A run that may write checks, in this order, before it fetches anything: the lock, then
a write a stopped run left half done, then the private layer (see The research layer),
then the date flip.

**The problem note** (since 2026-11-18). The scheduled task runs `pythonw`, which prints
nowhere, and nothing reads its exit code, so a refused or failed run would go unseen.
Like the daily backup task's failure file, the digest then leaves a short plain-text
note on the Desktop, `Bugatu run problem.txt`: when a daily run exits 1 (a write it
cannot finish, the layer check, a lost lock) or fails with an error, and when a run
between 8:00 AM and noon ET, the scheduled run or its late start, is turned away by the
lock. Each note gives the time in ET, what happened (for an error, the file and line it
was raised at) and
where the details are: the run's entry in `state/runs-pending.jsonl`. A later problem
adds its note below the first, and the next run that saves an issue deletes the file. A
hand run in the afternoon turned away by the lock leaves none, since its console shows
why. The path is `PROBLEM_FILE` in `digest.py`; the offline checks point it into their
temp folders, so no check touches the real Desktop.

**Replay** (since 2026-11-01). A rule fix used to reach only the issues made after it:
saved issues kept headlines, not the feed items behind them, so after the 2026-11-01
lane fixes the Oct 30 issue could not be redone (The Hacker News's fake login piece had
left the feed), and the earlier fixes were applied to saved issues by one-time scripts.
Since the 2026-11-02 run each issue saves its run's inputs under `inputs`: the new items
with their feed text, the KEV entries in the window, the story state the run started
from, the KEV records for every CVE those name, the feed health, and since 2026-11-11
the CVE IDs read from article text (`article_ids`, see Stories). That makes an issue
about 400 KB (245 items on 2026-11-01). The daily run builds its issue from those saved
inputs too (`build_issue`), so a replay goes through the same code as the run did.

`--replay [DATE]` remakes every issue from DATE (default the first with inputs) through
the newest, oldest first, each day starting from the story state the replayed day before
it left: a fix that stops Monday's headline counting as a report of attacks also takes
the carried-over report off Tuesday's story. It:

- refuses when a day in that span saved no inputs, since the story state cannot be
  carried through it, and says which day; the Oct 30 to Nov 1 issues have none;
- copies `state/issues/`, `stories.json`, `names.json`, `seen.json` and `usage.jsonl`
  to a new `state/backups/replay-<date-time>/` before writing anything, and refuses if
  it cannot. To undo a replay, copy back the issues, `stories.json`, `names.json` and
  `seen.json` only (a backup made before the names register holds no `names.json`:
  then delete `state/names.json`, and the next run rebuilds it from `stories.json`):
  `usage.jsonl` keeps the replay's own calls, which were spent either way;
  When `DIGEST_BACKUP_DIR` is set, that folder is also copied to its `backups/`
  subfolder, because the next daily run overwrites the self-backup with the remade
  issues;
- fetches no feed, leaves seen-state and the run log alone, logs itself under `replays`
  in `seen.json`, and saves the replayed story state as `stories.json` and the names
  register, carried day to day like the story state, as `names.json`;
- keeps every model output whose input is unchanged, and makes a call only for what
  changed or failed: a card with the same headlines and posts keeps its summary (one
  that failed on the day is drafted again); the week in brief is kept when it covers the
  same stories and items (each brief saves that as `basis`); AI groups are set again
  when the rules leave the same items unlinked, and grouped afresh when not, keeping the
  saved groups that still fit if that call fails; the second read keeps every verdict
  that passed its quote check on the day and reads only the items with none (new to the
  lane, or unread or dropped on the day), fetching their articles as they are now, not
  as they were. A day made without a key gets its summaries, week in brief and second
  read on a replay with one. With `--no-summary` nothing is drafted: a changed card goes
  without a summary, a changed week in brief is dropped (one saved before briefs had a
  basis is kept), and items with no saved verdict are listed as not read;
- builds every day in memory and writes only when all are made, so a failure while
  building leaves the saved issues as they were; a failure while writing names the
  backup folder to copy back;
- warns when a fix gives an earlier day's story a CVE that reaches a later day the day
  saved no KEV record for, since a KEV listing older than the window then cannot show;
- stamps each issue with `replayed`: the time, the commit, this replay's backup folder
  and the one holding the morning's issue (`morning_backup`, kept across replays), the
  items placed differently from the issue as last published, and what was kept or
  drafted. It prints those items day by day. The page footer says the issue was remade,
  when (the Eastern date), under which commit, and how many items stand differently from
  the morning's issue, or, on a day an afternoon update changed, from the issue as last
  published at that update's time (`against`). On such a day `first_edition_backup`
  names the folder the first update backed up, beside `morning_backup`; when a replay
  came before that update, the folder holds the replayed issue, and its own
  `replayed.morning_backup` names the morning's original;
- rebuilds a day that had an afternoon update once, the way the update rebuilt it (see
  The afternoon update below), and leaves a day with one run on the path above.

A replay changes what a past issue shows, so for the run measures the original in the
backup folder is what the reader saw that morning.

## The afternoon update

A day's issue is updated in place by every saving run after the first that day: the
5 PM trigger, or a hand run (see Running it). `run_update` rebuilds the whole day from
the morning's saved items plus the new ones and writes it over the same issue file,
under the run lock and through the write journal, as the first run does. It was built
as data on 2026-11-18 and switched on, with its marks on the pages, on 2026-11-23;
until then a second saving run the same day was turned away. The marks are under The
issue page.

What it does, in order:

1. **Nothing new?** When no fetched item is outside both `seen.json` and the day's saved
   inputs, it makes no call, writes nothing and logs itself as `nothing new` in
   `state/runs-pending.jsonl`. When fetched items `seen.json` does not list are all in
   the day's issue already, `seen.json` was restored from a backup or a write journal
   deleted, and the next morning would show them again: the entry counts them
   (`in_issue_not_seen`) and a note goes on the Desktop. They are not marked seen, since
   that would be a write.
2. **The backup**, before any model call or page fetch (below). If it cannot be made,
   the update stops, writes nothing and logs why.
3. **The day's inputs.** The morning's saved items, then the update's new ones, each
   stamped `added_at` with the update's time; the update's KEV list (entries new since
   the last edition stamped) and KEV records laid over the morning's; the update's feed
   health, errors and feed count, with the morning's health kept as `health_first`; and
   `runs`, one entry per run, the update's with its item count and `kev_release`. When
   the KEV feed fails at the update, the morning's KEV list and records stay. `now` stays
   the first edition's time and `prior` the story state the day began with, so only the
   new items can change a morning placement; an undated afternoon item sorts as though
   published at 9 AM. Article IDs reuse the morning's reading, so no page the morning
   read for them is fetched again; the lookups run over every CVE of the day, and the
   7-day cache answers the morning's.
4. **One build of the whole day** (`build_issue` with `update`). Rules come first: a
   morning item a rule now links to a story goes to that story. Every second-read
   verdict saved stands, and only items not read yet are read, at most 30
   (`update_read`). An item whose verdict the quote check dropped was read: it is
   neither read nor fetched again. An item an earlier run left unread, past the cap or
   because its call failed, is read now, its page fetched again. The drops and the pages
   not fetched are kept each once, and `read` is counted from the merged record (each
   item with a verdict or a dropped one, once), so a second update or a replay never
   counts an item twice. The AI cards last published stay (`extend_groups`): each is set
   again from its items still unlinked, a card left with one item dissolves into a row,
   and one call is made only when the offer changed. A proposal that touches one AI card
   joins it only with the items that hold every one of that card's own terms; one that
   touches two is dropped as 'would merge two AI cards'. A proposal the model makes
   again at a later update is saved once. When the marker fails, the Investigate today
   rows last published are kept and `stories.json` keeps the morning's readings.
5. **The safety check**, straight after the build and before any summary or brief call:
   an update that would lose any headline, row, post or KEV entry the last edition
   showed writes nothing. The KEV panel counts as a place an item can move to, so a KEV
   entry whose card no longer shows it (a vendor join undone by a second story from that
   vendor) is a move, not a loss. An entry only the panel showed is not held to the
   check, so one missing from the update's KEV list (CISA withdrew it) costs no update,
   and one an outlet covers later is new to its card, not a move.
6. **Summaries, the week in brief and the marks.** A card offered exactly the items it
   was offered before (`summary.offer_key`, the same choice `summarize_card` makes)
   keeps its summary word for word; new cards, changed cards and cards whose summary
   failed are drafted, and so is a morning summary an earlier update kept after a
   failed redraft (failed cards are retried). A draft that keeps no sentence counts as
   failed. When a redraft fails, or model calls are off, the morning summary stays with
   only the sentences whose cited item is still on the card, and none when no sentence
   is left. The week in brief is kept when it covers the same stories and items,
   drafted again when not, and kept with a label when that draft fails. Then the marks
   (`stamp_marks`).
7. **The write**: the usage line first (`edition: update`), then every page rendered
   and one commit, as the daily run does, its journal naming the backup.

**The backup.** `state/backups/update-<YYYY-MM-DD-HHMMSS>/` (UTC) holds what the update
may replace: the day's issue file, under `digests/` the pages the write renders (the
day's Left out page, this week's and last week's daily pages and week pages,
`weekly.html`, `index.html` and the report pages), and `stories.json`, `names.json`,
`seen.json` and `usage.jsonl`, each copy checked by size. When
`DIGEST_BACKUP_DIR` is set the folder is copied to its `backups/` subfolder too; if
only that copy fails, the update goes on and its run log entry says so
(`backup_copy_error`). Nothing deletes a backup, and none lives under `digests/`. The
issue names the folder holding its first edition (`first_edition_backup`), and later
updates keep that name.

**What the saved issue gains**, only once a day has had an update (a day with one run
saves exactly what it did before):

- `editions`: `{at, kind: first}`, then per update `{at, kind: update, added,
  new_stories, cards_changed, moved, backup}`. `cards_changed` counts the cards last
  published whose summary offer changed; `moved` counts the Moved marks the update set.
- `moves`: every placement an update changed, kept across later updates and replays.
  A story that changed lane is `{kind: story, story, before, after}`; an item or post
  now held by something else is `{kind: item or post, source, link, before, after}`.
  Each carries the mark it set (`mark`) and, for an item, where it went (`to`).
- `moved` on a card, row, headline, post or KEV panel row: `{from, at}`, 'from' being
  the old lane for a story, or what an item left: 'the X card', 'Single items', 'Social
  posts', 'Patch roll-ups', 'Added to CISA KEV' or 'Left out'. An item that only gained
  a place is marked `{also, at}`; one that only left a place is marked `{from, at}`
  where it still is (a KEV entry whose card no longer shows it, on its KEV panel row),
  so every move is marked. The Left out page carries none. A later update and a replay
  set the marks of earlier moves again wherever the item still sits where the move put
  it.
- `added_at` on every headline, row, post, Left out row and KEV row an update fetched;
  `added_at` on a card and `new_story` on a story's row when the story first appeared
  in an update.
- `summary.at` on a summary an update drafted; `before` (`{drafted, added, at}`) on a
  morning summary or week in brief kept after a failed redraft.
- On the marker: `added_at` on a row that reads Investigate today only since an update;
  `kept`, the rows last shown at Investigate that no longer read it, each with its
  current reading and the time it left (or `gone` when it is not read at all); and,
  when the marker fails at the update, `failed_at` with every row last shown in `kept`.
- `lane_check.by_run`: how many items each run's second read read.
- `ai_groups.offer: update`, its `offered` being what the model last saw.

**Its run log entry** (`kind: update`) has the counts above, the backup folder, the KEV
release, the summaries' counts (`new_cards`, `changed_cards`, `retried`: the cards that
needed a draft; `drafted`, `kept` and `fallback`: what each card got), `grouping`
(`called` or `kept`), `second_read.read` and `week_brief` (`kept`, `drafted`,
`fallback`, or `none` when it needed a draft, got none and had no brief to keep). With
a model and no fatal stop, new, changed and retried cards add up to the summary calls;
with `--no-summary`, no key, or drafting stopped by a fatal error, fewer calls are made.
A failure before the write is logged as `failed` in `runs-pending.jsonl`, once, also
when the update runs under the run lock, and leaves the issue, every page,
`stories.json`, `names.json` and `seen.json` byte for byte. A lost lock is logged as 'lost the lock'.

**A replay of a two-run day** builds it once, through the same update path, from the
day's saved inputs: the saved verdicts and AI cards stand (no call when the offer is
the one saved), summaries and the week in brief go through the replay's own rules (a
kept morning summary is drafted again with model calls on and stays with
`--no-summary`), and the moves, marks, editions, backup name and marker stamps are
carried. A marker that failed at the update and fails again in the replay keeps that
update's `kept` rows and `failed_at`; one that reads again has its own rows and keeps
none of the failed marker's. With no rule changed and model calls off it gives back the
same issue apart from `replayed`, which gains `against`, the time of the edition it
compared with; with model calls on it reads no item the update read, dropped verdicts
included.

## Deliberate non-goals

- **No ranking.** Source count is a fact about a story, never a score. Media volume
  tracks newsworthiness, not danger. `cve-prioritization` ranks. The daily page sorts
  by newest activity. Coverage orders in one place, the weekly page, a look back where
  coverage is the question (the analyst, 2026-11-02): its story cards run most sources
  first, then most social posts, and the page labels that as coverage, not a priority;
  the week in brief covers the most-covered stories. A priority marker built on exploitation, reach and change, never on
  coverage, ran in shadow mode from 2026-10-31: computed and saved, not shown. Since
  2026-11-17 the daily page shows its Investigate today rows in a side panel; Watch,
  Read only and version 2 stay off the page (see "The priority marker, in shadow mode").
- **No blended summary.** Each source keeps its own headline and link. A blended
  paragraph is how one outlet's claim gets attributed to another. The optional AI
  summary keeps to this: each sentence names one source (see "The AI summary").
- **Rules link; a model only groups what they leave.** Parsing, extraction, linking
  and lanes are deterministic, so they are free and testable. The model steps are
  optional and checked by code: the AI summary, whose every sentence is tested against
  its source; the AI grouping of items no rule linked (since 2026-10-31), kept only
  on terms code finds in every item, never joined to a story with a key, and labeled
  on the card; and the second read of the Reported exploitation lane (since
  2026-11-01), which flags an item and, since 2026-11-17, moves one out of Reported
  exploitation when its quote passes a word guard, or since 2026-11-18 to Attackers
  probing when the quote names a honeypot or only probing (see "The second read").
- **No fuzzy matching in the rules.** Stories link on exact keys, names and KEV
  product names, and every softer join is labeled on the item. Two outlets on one flaw
  is the signal, not a duplicate. Fuzzy headline matching is the part that fails
  review; the AI grouping is the one judgment of 'same incident', and it says so.

## Sources

`scripts/feeds.json` lists every feed with a `kind` (agency, news, research, social)
and the date it was last verified live.

| Kind | Feeds |
|---|---|
| Agency | CISA KEV (catalog JSON), CERT-EU advisories |
| News | Dark Reading, BleepingComputer, The Hacker News, SecurityWeek, The Register (security), Cybersecurity Dive, Risky Business News, The Record |
| Research and vendor teams | SANS ISC, watchTowr Labs, Google Threat Intelligence, Volexity, GreyNoise, Unit 42, Cisco Talos, Rapid7 |
| Social | Bluesky: GreyNoise, Shadowserver, Kevin Beaumont, Catalin Cimpanu, Microsoft Threat Intelligence. Mastodon: Kevin Beaumont, Will Dormann, watchTowr, Clément Labro. Website RSS: Dark Web Informer. X (through Nitter): MSNightmare2000, 0xsha, jonasLyk, watchTowr |

- **CISA KEV** is read from the catalog JSON. Entries added in the last 30 days become
  items that link to the entry on CISA's catalog page. A story or row whose CVE is
  anywhere in the catalog carries a "KEV" chip, read from the whole catalog (since
  2026-11-01), so a listing older than the run's window still shows. The chip shows
  no date since the evening of 2026-11-01 (the analyst's call); the listing date is
  its hover text, and the KEV panel lists each entry with its date. A single item's
  row says 'KEV' in its meta line, also without the date. A listing never decides a
  lane (see Lanes).
- **A feed's redirect** is followed only to a public web address, by the same check page
  reads use (since 2026-12-02, from the social feeds change's security review): a
  feed's server could otherwise point the scheduled run at this machine's own services
  or the home network, and the Sources panel shows a failed feed's error text on hover.
  An address with a user name or a backslash before its host is never public. A refused
  redirect fails the feed like any other error, its hover text naming the status code
  and the server's reason words ('HTTP Error 302: Found'), never the address it pointed
  to. A feed's error text is cut to 120 characters after its type, as a page read's is.
  The address in `feeds.json` itself is not checked, and X feeds refuse every redirect
  (below).
- **Feed text is cleaned** before keying: markup stripped and entities decoded on both
  sides of the unescape, because Dark Reading and ISC escape twice ('Risks &amp;amp;
  Rewards', '&#x5b;Guest Diary&#x5d;'). Emoji come out of headlines.
- **A feed's repeated entry** is kept once: the 2026-10-31 issue showed one Catalin
  Cimpanu Bluesky post twice in the Social posts panel. The same link from two
  different feeds stays, one per source.
- **Full-post summaries are cut** to 1,500 characters at a word boundary. Google Threat
  Intelligence ships whole posts, up to 72,000 characters, whose CVE lists would
  otherwise read as bulletins. Headlines are cut the same way past 300 characters (since
  2026-11-23). The longest saved headline is 153 characters, so no real
  one is cut; the cap stops a feed whose title field carries a whole article from being
  read in full by the word patterns. It is applied after the markup is stripped, so it
  does not bound that step. That step is bounded on its own since 2026-11-30: the
  security review of 2026-11-23 found the markup and feed-parsing patterns
  (tag stripping, the lenient reader, the Nitter quote, the article reader) slowed with
  the square of a hostile title's, summary's or page's length, 160,000 characters of '<'
  in one description taking 14.5 seconds. They now run in time that grows in step with
  the length and find exactly what they found before: no saved or live item, page or
  summary cleaned differently in the old-against-new check (`test_hostile_markup.py`
  times each pattern on the input that made it slow and compares the two on random
  markup).
- **A newsletter is read by its headline.** Risky Business News puts the lead story in
  the headline and lists the others in the summary ('In other news: ... PHP2Shell
  exploitation gets underway'), which filed a ransomware supply chain bulletin under
  PHP2Shell. Its feed is marked `headline_only`, so keys, signals and lanes come from
  the headline, and the AI summary is not given the other-news list.
- **The Hacker News is read from its own feed** (since 2026-11-17), not through
  FeedBurner. On 2026-11-17 FeedBurner did not refresh from 7:27 AM to 2:17 PM ET, so
  THN's 10:17 AM Oracle Java story reached it four hours late. THN's own Blogger feed
  (`/feeds/posts/summary?redirect=false`) had that story when checked at 1:45 PM ET,
  and carried a 2:34 PM story within 31 minutes while FeedBurner did not. Its links are
  `http://`, so the feed is marked `https_links`: each link is turned into `https://`
  and keeps the seen key FeedBurner gave it.
- **Malformed XML gets a lenient reader.** Rapid7's feed carries a raw '<SESSION_ID>'
  in a code sample and strict parsing rejects the whole file. The fallback reads item
  boundaries and fields by pattern; a page with no items still fails.
- **The issue has a Sources panel** giving each feed's state: new items, quiet since
  the newest item's date, read leniently, did not load (the error shows on hover), or
  possibly abandoned. That last one means the feed has loaded with no items for 14
  days; research teams that post every few weeks show as quiet, never abandoned.
  Failures are reported, never retried on assumptions: the source research saw Talos
  and Huntress return 403 to one client and 200 to another.
- **Social feeds are profile RSS.** Bluesky and Mastodon profile pages serve RSS
  (`bsky.app/profile/<handle>/rss`, `<instance>/@<user>.rss`). Kevin Beaumont is read
  on both because he posts different things on each; his Mastodon feed is busy, 20
  posts in one day on 2026-10-30. Teams with a blog (watchTowr, ZDI, Unit 42, Rapid7,
  SANS ISC) are read from the blog; watchTowr's Mastodon posts were added on
  2026-11-12 because they come earlier and say what its honeypots see.
- **Dark Web Informer is read from its website** (since 2026-12-02). Its owner parked
  the Mastodon account on 2026-11-22 and now posts only on the site, X and Telegram; the
  run had read nothing new from Mastodon for 10 days, with no error, because the feed
  still served its last 20 posts. The site's RSS (`darkwebinformer.com/rss/`) carries 2
  to 4 rewritten news articles a day, and the feed keeps `relay` and `left_out:
  "count"`. Its items are articles with a headline and an excerpt, where every profile
  feed gives a post all its words in one field, so the feed is marked `titled`: the
  headline is joined to the front of the post's text at load (`fold_title`), because
  every social reader (the relay noise check, the page, the grouping prompt) reads that
  text alone. Kept apart, a sentencing headline over a clean excerpt escaped the noise
  check and a CVE id named only in the headline did not spare its post (the code review,
  2026-12-02). Its X account posts more than a twice-daily
  Nitter read keeps up with (21 posts in about 2 hours on 2026-12-02), so it is not read.
  The Mastodon feed moved to `retired_feeds`, which keeps its kind and `trailer`, so a
  replay of an earlier day still labels and cuts its posts as before (`known_feeds`).
- **X through Nitter** (since 2026-11-12). The X API charges per post read, which the
  analyst declined. An account that also posts on Mastodon or Bluesky is read there,
  unless that copy leaves posts out. watchTowr is read on both since 2026-12-02: its
  Mastodon account carries a hand-picked part of its X posts and left out its in-the-wild
  posts of Nov 19, 24 and 25 (checked with the Mastodon API, replies included). A post on
  both shows twice, the analyst's choice over missing the X-only posts. The
  accounts read on X (`'platform': 'X'` and a `handle` in `feeds.json`) are
  read from public Nitter instances' RSS, `https://<instance>/<handle>/rss`.
  `nitter_instances` lists the instances that served full, current feeds when probed
  (5 of 23 on 2026-11-12; 4 of 7 on 2026-12-02); each X feed tries up to six (the whole list today), starting at a different one
  per feed so no instance takes every request, 15 seconds a read and 30 in all, with
  no redirect followed (`load_x`). A response counts only if it is RSS whose channel
  names the account and holds posts; when none answers, the feed fails like any other
  and the run goes on. Since 2026-11-23 the X feeds are read at both daily runs, about
  six more requests a day (eight with watchTowr's X feed, since 2026-12-02), so the check for missed posts (`gaps`, below) runs twice a
  day too. The instances are volunteer mirrors the project does not run,
  and a security review on 2026-11-12 found one could make up a post under a
  researcher's name, a GitHub link to malware say. So the feed is read from the first
  instance that answers and checked against the next one that does: a post both served
  with the same text and quote is 'agreed', and only an agreed post keeps the
  `researcher` rule and can give a first-post line. Since 2026-12-02 only an agreed post
  shows the web addresses in its text as links; an unagreed one shows them as plain text,
  so one rogue instance cannot put a clickable malware link under a trusted account's
  name on the public page (the security review that day, when watchTowr's X feed was
  added). A post row saved before then carries no 'agreed' and counts as unchecked. Its
  'Open the post' link always goes to x.com. With one instance answering, the
  posts still load and none is agreed; a post first seen unagreed is not checked again
  on a later run, since the seen-state skips it. No X post moves a lane (the 'mirror'
  flag, read by `lane_detail`), since a lane a post sets is saved with the story, and
  none is offered to the AI card summary. `parse_nitter` takes the
  post from the item's title, the account's own words: the description adds a quoted
  post's text and a link card's, other people's words, so a quoted post is kept only
  as 'Quoting @handle' with its link, and card text is dropped. When a post has no
  text of its own, Nitter's title is a stand-in (the card's headline, or 'Image'), so a
  post whose description does not open with its own paragraph gets no text. Reposts
  are dropped; replies are kept without their 'R to @handle:' prefix, and a pinned
  post loses its 'Pinned:' and is kept out of the gap reading below, since it can be
  months old. Each post links to
  `x.com/<handle>/status/<id>` from its guid, the X post ID, so the same post read
  through two instances is one post to the seen-state, and links in the text to an
  instance are rewritten to x.com. The Sources panel names the instance that read each
  X feed and the one that checked it, and `seen.json`'s run log keeps it (`x_feeds`) for the trial review. The
  instances' operators ask not to be scraped. The X posts ship on the public snapshot
  pages like any other post, so these feeds carry `"showcase": true`. `scripts/showcase.py`
  stays as a guard for a feed marked `"showcase": false` later: the public render
  (`scripts/public_render.py`) passes `feeds.json` and each saved issue it uses through
  it and refuses to go on if anything would change. The filter removes
  every trace of a private feed: its posts, items, health and Sources rows, first-post
  lines and the row notes that carry one, its entries in `seen.json`, the Nitter
  instance list and the rows that name an instance, and it brings an issue's feed and post counts, and
  each card's 'N social posts', down to match. A trace it cannot place (a handle in
  free text, even a showcase outlet naming the researcher, or a shape it does not
  know) stops the build with where it is, rather than shipping. A feed whose
  `showcase` is set to anything but true counts as private; only X feeds can be
  private today, and the filter refuses any other kind rather than filter it part
  way. A feed taken out of the
  run moves to `feeds.json`'s `retired_feeds` with its showcase mark rather than being
  deleted, since old saved issues still name it, and a feed the saved data names that
  `feeds.json` does not know, live or retired, stops the build. While no showcase feed
  reads X, any 'Author, X' feed, X post link saved bare in a list (the seen links) and
  host name starting `nitter.` counts as private even unrecorded.
  Over the 20 saved issues of 2026-11-18, every page, Left out page and week page
  rendered from the filtered issues names none of the three accounts. Filtering the
  pages already written to `digests/` would not work: the build must render the
  filtered issues anew. The filter covers data only: the scripts, these docs,
  `keys.json` and the test fixtures name the accounts in comments and examples, so the
  build must scrub or gate those files on its own (`Filter.scan_text` finds them).
- **A full social feed newer than the last run is flagged.** A profile feed holds about
  20 posts. When a social feed has 15 or more dated posts and even its oldest is newer
  than the last good fetch, posts likely fell off its end between runs, and its Sources
  panel line says 'may have missed posts since the last run' (`gaps` in the run log).

## Social posts

Posts sit beside stories and never build them. `link_stories`
never sees a post: a post never opens a story, teaches one a name, or counts as
coverage in the KEV panel. A post does count toward its story's lane (since
2026-11-01, decided by the analyst: nothing in the digest verifies an outlet's claim
either, so a post reporting exploitation is reported exploitation until a report grades
it). `attach_posts` hands each story the posts beside it, the lane reads their words
like an outlet's, a report is saved in `exploited_by` for later days (a post on a saved
story with no news today too), and the reason names it as a post: "Reported as
exploited by Catalin Cimpanu (Bluesky post)". A question ("Anyone seeing exploitation
of CVE-2026-1234?") reports nothing.

Sensor networks are read differently. Feeds marked `telemetry` in `feeds.json`
(GreyNoise's blog and Bluesky, Shadowserver's Bluesky) see exploitation mostly on
honeypots: GreyNoise's PHP2Shell tracker counts "a session on a vulnerable GreyNoise
sensor in which the web server ran operating-system commands" as a successful
exploitation. That is the evidence the analyst ruled out for a KEV listing, so a sensor
network's exploitation wording puts a story under Attackers probing, with the line
"Exploitation reported by GreyNoise (Bluesky post), a sensor network whose sightings
come mostly from honeypots, so it reads as attackers trying." An outlet's report still
wins the lane. One exception, found while testing on the live feeds and confirmed by
the analyst on 2026-11-01: a sensor network's
item that names victims or compromised systems (`lanes.telemetry_victim_words`) is a
report of attacks, as in Shadowserver's "Zimbra compromises associated with
CVE-2026-73570 exploitation are spreading. 274 instances seen compromised". On the
2026-11-01 feeds the telemetry rule moved 43 items from the first lane to probing and
kept 6 there on that exception.

`link_social` places each post, reading only:

- **Beside a story** whose CVE, advisory ID or name the post carries ('#php2shell'
  counts), or whose KEV product it names under the summary rule (Brotli yes, PHP no). A
  post can sit beside several stories. Stories saved from earlier days count too, so a
  post about a KEV entry no outlet has covered still finds it.
- **On the card** of each such story, as rows like the headline rows, newest first,
  quoted as written: author and date on the left, the text on the right, cut to two
  lines (three in the side panel) with a 'more' button where it runs longer, and each
  web address in it an underlined link showing only its site ('hunt.io/…'). The site is
  the host name, never the part before an '@', so 'https://paypal.com@evil.example/'
  shows evil.example. Three show and the rest
  fold. Dashed boxes, four shown, until 2026-11-02, when the analyst found they took too
  much room: one Kevin Beaumont post with a long address ran fifteen lines. The cut
  needs the page's script; without it, and on a printed page, every post shows in full. No post carries an UNVERIFIED tag since 2026-11-02 (the analyst: no source
  here is verified, so tagging only posts implied the outlets' claims were). Posts that disagree sit side by side with their dates and are never
  reconciled: on 2026-10-26 Shadowserver saw "no confirmed exploitation" of PHP2Shell,
  and on Oct 28 GreyNoise saw the first successful exploitation.
- **In the Social posts panel** when the story has no card today (a single-item row,
  linked; a KEV entry with no coverage; a story from an earlier day), and for an
  in-scope post no story holds. Since 2026-11-17, as a trial, such a post can also sit
  on an AI card, or in the panel naming one article, when the AI grouping matched it;
  it is shown only, labeled "Matched by AI on shared terms" (see "Posts in AI groups").
- **On the Left out page** when it names no flaw or attack, which is most of them: 44
  of 54 posts on the Oct 23 to 30 feeds.

Each post shows its platform's mark before the author, in place of the platform word
(added 2026-10-31): a social feed is named 'Author, Platform' in `feeds.json`, and the
platform after the last comma picks the mark. The mark names the platform to screen
readers and on hover. Bluesky, Mastodon and X have marks (`PLATFORMS` in `issue.py`,
path data from Simple Icons, CC0; the marks belong to their owners, drawn in each
brand's color, except X's black, which takes the text color so it reads in both
themes). A check fails if a social feed's platform has no mark, so a new
platform gets one before its feed is added. The Sources panel and AI summary
citations keep the full feed name as text.

Three feed flags change how a feed's posts are read (2026-11-12, the analyst's calls):

- **`researcher`** (MSNightmare2000, 0xsha, jonasLyk, Clément Labro). A post that links
  a GitHub repository or names a `scope.researcher_signals` word (PoC, exploit, LPE,
  EoP, privilege escalation, bypass) is in scope (`researcher_drop`).
  MSNightmare2000's SignDrop post of 2026-11-11, 'Basically InstallerFileTakeOver but
  superior' and a GitHub link, named no flaw word and would have been left out; Catalin
  Cimpanu reported the zero-day the next day. A researcher's post still never opens a
  story. Instead each run saves the researcher posts of the last 14 days' issues in its
  inputs (`researcher_history`), and a story opening today whose CVE, ID, name or
  strong term an earlier one carries, dated before the story's first item, gets the
  line 'First posted on X by MSNightmare2000, Nov 11' with a link (`first_posts`).
  The story saves the line in its state, so it stays on the story's card on later
  days and on its weekly card, under 'Before the outlets'. On an X feed only a post
  two Nitter instances served alike keeps the flag (see X through Nitter above).
- **`relay`** (Dark Web Informer). The feed rewrites outlet and vendor news, so its
  posts support no lane and never join `exploited_by` or `supply_by`; they still sit
  on cards and in the panel. The AI card summary is never offered them, and the
  weekly page leaves them out of each card's post count and the order it sets
  (`relay` on the post's row). Since 2026-11-18 a relay post no story holds is read
  against the arrest, court ruling and business patterns an outlet's headline is
  (`relay_noise`), unless it names a CVE ID, and goes to Left out on a match: a sentencing post ('sexual
  exploitation') and an acquittal post ('exploiting a vulnerability') reached the
  Social posts panel on Nov 18. Other feeds' posts are not, since one line of a
  newsletter post ('US arrests an AI deepfake gang', Catalin Cimpanu, Nov 9) would
  drop its other headlines.
- **`trailer`** (Dark Web Informer's Mastodon feed, since 2026-11-18, kept on its
  retired entry; its website's excerpts carry no advertisement). A pattern for the advertisement
  a feed ends its posts with, cut before anything reads the post (`strip_trailers`, run
  on the saved inputs, so a replay cuts it too). About half of Dark Web Informer's posts
  end 'No delays. No guessing. No redactions. ... darkwebinformer.com/pricing ...', and
  one sat on the Java4Shell card on Nov 18.
- **`left_out: "count"`** (every X feed and Dark Web Informer). Posts that name no
  flaw or attack are counted per feed on the Left out page, never printed: these
  accounts post mostly breach claims, ads or personal posts.

Mastodon wraps each link in spans; social text drops those inline tags without a
space, so a link reads as one URL again. Bluesky's '[contains quote post or other
embedded content]' is left as Bluesky wrote it.

## Boundary with the CVE skills (private run only)

The CVE skills are the analyst's own research and report tools; they are not in the
public repo. This is a tip sheet, not evidence. `cve-assisted-research` filters aggregators
entirely and never treats News Media as an `original_record` for an exploitation
claim. The digest itself is never cited: no issue, card or digest page ends up in a
research file's source table. What a digest item points at may, on the same terms as
anything a search finds: a research team's own post that Bugatu lists is a candidate,
which research captures live and labels; a news item is only a lead to the party that
did the work; a social post is a lead to its author's own evidence. Triage and research go to the primary
records.

This wording was adopted on 2026-11-01, when the analyst approved it. It replaced "A
digest link may tell you a CVE is worth looking at; it must never end up in a research
file's source table", which read literally blocked the update queue's leads.

## The research layer and the desk (local only)

Added 2026-11-01. On the analyst's own computer the digest can read the folder the CVE
skills write (`cve-assisted-research` and `cve-assisted-reports`) and join it to the
stories. It is on only when the `DIGEST_ANALYSIS_DIR` environment variable names that
folder; set it as a user environment variable, like `DIGEST_BACKUP_DIR`, so the
scheduled task sees it. A fresh clone, the public showcase and the offline checks have
no such folder, and their pages render exactly as before. The path never lives in
`keys.json` or `feeds.json`, which ship publicly. The code is `scripts/research.py`
(reading and joining) and `scripts/desk.py` (the HTML).

**The layer check** (since 2026-11-18). Every run rewrites this week's and last week's
daily pages, so a
run from a shell without `DIGEST_ANALYSIS_DIR` would strip the desk link and the
unpublished report chips from all of them. A run that saves the issue with the layer on
records it in `seen.json` (`layer`, with the run's time). While that record is there
and the variable is unset or blank, `--replay`, `--rerender`, `--refresh-pages` and a saving run on a day
that already has an issue are refused with 'the private research layer is off in this
shell', write nothing, and log the refusal in the pending run log. A day's first run
goes ahead without the layer, so the scheduled run is never lost to it, and logs
'private research layer off'; it leaves the record in place. To turn the layer off on
purpose, remove `layer` from `state/seen.json`. A state folder that never had the layer
(a fresh clone, the showcase) has no record and is never refused, and a variable that
names a missing folder is not refused either: the pages render without the layer and
that is logged. A layer that fails to load (an error while reading the research)
costs nothing either: the pages render without it, and a saving run puts the error in
its run log entry as `layer_error`; the saved issue and the pages are the same as with
the layer off.

It reads files and nothing else: no fetch, no model, no write into the research, and
nothing in the saved issue data, so a later `--rerender` shows the research as it is
then. What it adds:

- **In the masthead** of every page, a LOCAL ONLY Your desk link with a count. Besides
  it, the layer adds its unpublished reports to the report chips, Exploitation Status
  lines and Recent reports panel below.
- **Published reports are public (2026-11-04).** The analyst: a report that appears on
  github.com/nguyenaax/cve-reports belongs on Bugatu, as public. `scripts/published.py`
  reads that repo's README index (CVE, title, Exploitation Status, Zero-Day, report date, file) at
  the local clone's `origin/main`, so only what has been pushed counts, and every page
  shows those reports whether the layer is on or not. The clone is `DIGEST_REPORTS_REPO`
  when set, else `cve-reports` beside the analysis folder, else beside the skills repo;
  with none, or a git failure, the pages show no published reports. With the layer on,
  a CVE whose report is published links its Bugatu page and shows the published status;
  only unpublished reports link the copies on this computer, and those wear LOCAL ONLY
  in the panel.
- **Each published report has its own page in Bugatu (2026-11-04).** The first build
  that day linked the GitHub copies; the analyst then asked for the reports' own pages
  in Bugatu, since "my reports are supposed to support the cards that show up in the
  daily/weekly digests" (the repo was private then, so a GitHub link was a dead end for
  any other reader; it has been public since 2026-11-29). `scripts/reportpages.py` renders each published report from its copy
  at `origin/main`, never the analysis folder's working copy, into
  `digests/reports/<CVE>.html`, with `digests/reports/index.html` listing them all,
  newest first. A report edited after publishing therefore shows as published until it
  is published again. The page uses the desk report page's renderer (`desk.report_parts`,
  the long tables folded, `desk.REPORT_CSS`) but carries nothing of the private layer:
  no LOCAL ONLY, no desk link, no research capture date, no items-since aside and no
  GitHub link, so it is the same with the layer on or off. Its label, and the index's,
  said "for working use and not reviewed" until 2026-12-02, when the analyst said they
  had read all 7 published reports as published. The claim belongs to the text that was
  read: `reportpages.REVIEWED` holds the sha256 of each report's published Markdown as
  read that day (cve-reports `origin/main` 83bfe98), and a page says "reviewed by the
  analyst" only while its published copy still matches. A report published later, or
  republished after a rewrite, shows "for working use and not reviewed" again until the
  analyst reads it and its new fingerprint is added; the index says reviewed only while
  every listed report does. The desk's LOCAL ONLY pages keep "not reviewed", since the
  desk also shows the frozen reports and the research. The report page's side column, On Bugatu,
  links the newest card or row of every story that carries the CVE, read from the saved
  issues whose pages are on disk (`load_issues` reads only those, so a checkout rebuilt
  from the saved state alone finds no stories until its pages are re-rendered). The run
  writes these pages before the issue pages and links only the ones it wrote, so a copy
  git cannot give costs that report its page and its links, logged, never the issue
  pages; pages of reports no longer published are removed. A run that cannot read the
  index at all sees nothing published, so it removes every report page and unlinks the
  chips until the next run that can read it, as the issue pages already treat it. The desk
  keeps its own LOCAL ONLY report pages for every report in the analysis folder.
- **Publishing refreshes the report pages (2026-11-30).** Until then only a news run
  rendered the report pages, so seven reports republished on the evening of 2026-11-29,
  after the 5 PM run, kept their old versions on Bugatu (without the assessed CVSS
  reasoning) until the next morning. The analyst asked whether the news pull and triage
  should be separate from report publishing, and chose this: `cve-publish-report` runs
  `digest.py --refresh-pages` after a push that moved GitHub's `main`, pointing it at the
  clone it pushed (`DIGEST_REPORTS_REPO`). It rewrites the pages the newest issue's run
  wrote (that issue's pages, the daily pages of its week and the week before, the week
  pages, `weekly.html`, the list of issues, the report pages and the desk) from the saved
  issue and the reports `origin/main` holds now. Like `--rerender` it fetches no feed and
  drafts no AI summary, and it saves no story or seen state of its own; it holds the run
  lock (logged with mode `--refresh-pages`), may finish a stopped run's write first, and
  is refused while the private layer is off. A published index it cannot read stops it
  before any page is written, since rendering nothing published would remove every
  report page, and a report page left off makes it exit 1. The publish script skips the
  refresh while `state/run.lock` exists and from 10 minutes before to 5 minutes after
  the 9 AM and 5 PM runs, so it never takes over or turns away a news run. It reads the
  'refreshed the pages of' line as well as the exit code, because a refresh turned away
  can exit 0; without that line it says the pages were not refreshed and the next news
  run updates them, and the publish still counts as done. Older issue pages keep the
  pages their own runs wrote, as a news run leaves them.
- **CVSS at the top of every report page (2026-11-05).** The report skill keeps its Key
  Facts table at the foot, above Sources, and outside reads that asked for the whole table
  at the top were turned down for the report itself. On Bugatu's report pages the analyst
  chose to move the CVSS row alone to the top. `desk.render_md` takes the CVSS row out of
  the key-facts table, the one table with no header row, and the other key facts stay
  where the report puts them. The table is matched, not its heading, because the older
  published reports carry it under the bottom line with no Key Facts heading, so their
  CVSS moves too. The first build that day put the cell as written on a line under the
  Exploitation Status; the analyst found it did not look uniform, so the top of the page
  is now one block of facts (`desk.facts`), above the bottom line. Every fact in it is a
  tile, a small capital label over its value: the Exploitation Status and the report date
  side by side on the first row (the desk adds Research captured), and the CVSS on a
  full-width row below, so a vector fits on one line. The CVSS cell is taken apart only
  in the report skill's own shape (score, severity word, vector, provider in parentheses,
  entries joined by '; ', the CNA's first): each entry is its score and severity in the
  same chip as the Exploitation Status, the provider beside it as written ('assessed'
  for the research's own 4.0 score), and the vector below in small type with no
  shading, wrapping only after a slash. A cell in any other shape shows whole, as written.
  The report's Zero-Day bullet follows as a Zero-Day item of its own, a Yes with its
  dates (since 2026-11-12). The tiles share hairline dividers that follow any wrap,
  so on a phone they stack.
  No severity colors: the chips stay as neutral as the Exploitation Status chip. A report
  with no CVSS row gets no CVSS tile. The label above the report says the CVSS row was
  moved and that Bugatu changes nothing else; the Markdown on GitHub and in the analysis
  folder is not touched. The desk's LOCAL ONLY report pages do the same.
- **In the Wild subheadings in the contents list (2026-11-10).** The analyst asked for the
  In the Wild Reports subheadings in the "In this report" list beside the report.
  `desk.render_md` gives each `###` subheading an anchor (its section's ID, two hyphens,
  its own slug) and `desk.report_parts` lists each one right under its section, indented
  like a lane group in an issue's contents. A folded section's subheadings stay out of the
  list, since they would point into a closed fold; the report skill writes subheadings
  only in In the Wild Reports, which is never folded. The desk's report pages get the
  same list.
- **Executive Summary and Timeline milestones (2026-11-10).** The report skill now opens
  on an `## Executive Summary` of labeled bullets instead of the one-paragraph bottom line,
  and marks up to four Timeline milestone rows (date and label in bold). The renderer
  shows a bullet's indented points as a nested list, sets the Executive Summary in the
  tinted block the bottom line had, tints a milestone row in the exploited color, and the
  folded Timeline's 'Show all' line says how many milestones are marked. These are the
  report's own Markdown, so the label's 'changes nothing else' still holds; an older
  report with a blockquote bottom line renders as before.
- **Key Facts header and row labels (2026-11-18, 2026-11-19).** Since the report skill's
  2026-11-18 layout the key-facts table opens on a `| Fact | Detail |` header instead of a
  blank one. `desk.render_md` finds the table by either header and shows it header-less as
  label and value rows, as before, and the label above the report now says "its Key Facts
  header row left out" when the report carries one. Each label is a row header
  (`<th scope="row">`), so a screen reader announces it with its value; `tbody.kv th` keeps
  the look the first cell had. Tables with a header row keep plain cells. The report's
  rule rows read `|:---|` since 2026-11-19 (GitHub centers a header otherwise); the
  renderer reads them as rule rows either way and sets its own headers left.
- **Rating in the summary, a thin line, varied headings (2026-11-10).** After a design
  review of five vendor write-ups, the analyst asked for less space at the top, the
  Exploitation Status merged into the Executive Summary, and headings that break the page
  up. The report skill now writes the rating line as the summary's first bullet, so
  `desk.facts` is one thin line under the title instead of tiles: the report date (the
  desk adds Research captured), then the CVSS as score, severity and provider (laid out
  since 2026-11-12 as one row per score, below). The Exploitation Status leads that line only for a report in the old shape, whose rating
  line sat under the title and is dropped from the body; a new-shape report keeps it in
  the summary, where its grade is shown as a chip. Public pages read the status from the
  report itself, not the README index column, so the Zero-Day field has an answer. Section
  headings are larger with more space above; In the Wild subheadings carry a left bar and
  a count of the paragraphs under them that open on a source, left off a subheading that
  holds a group written as one paragraph, which the count would undercount; the source
  that opens each such paragraph is bold. The label names the counts as something Bugatu
  adds.
- **One row per CVSS score (2026-11-12).** Reading a report page, the analyst asked of
  the CVSS line and the line of vectors under it, "is 2 places really necessary? these
  can be combined": each score appeared once with its provider and again under it as a
  vector naming the same provider. `desk.facts` now gives the CVSS a line of its own
  under the dates, one row per score: score and severity bold, the provider beside them
  once, and the vector to the right in small muted type, the rows' vectors lined up in
  one column and wrapping only after a slash, in balanced lines so no segment is left
  alone on the second. A report with one score has one row. The line under the title
  keeps the report date (and on the desk Research captured, and on an older report the
  Exploitation Status chip) as before. The CVSS has its own line because a vector never
  fits beside the dates; wrapped there, it opened its line on the divider between facts.
  A cell not in the report skill's shape still shows whole, as written, now on that same
  CVSS line. A design review checked the rows at desktop widths in both themes.
- **Why assessed, and IoC context (2026-11-25).** Since report skill version 2026-11-25.2
  a report carries an "Assessed 3.1 reasoning" and an "Assessed 4.0 reasoning" row under
  its CVSS row, each the research's Justification for that assessed score. `desk.render_md`
  lifts them with the CVSS row, so they never show in Key Facts, and `desk.facts` puts each
  under its assessed score's vector as a closed native dropdown labeled "Why assessed"
  (no script; it opens by click, Enter or Space, and its marker is the text label and the
  browser's triangle). The text is escaped, with only its backtick spans set as code, so a
  link, image or tag in it never reaches the public page. The CNA's entry has no dropdown,
  and a leading "none published (<CNA>)" now shows as plain text above the assessed rows
  instead of the whole cell as written, so a published page whose CVSS cell opens that way
  (three pages on 2026-11-25) changes on the next run even
  with no reasoning rows. A line that carries a dropdown is a div, since a dropdown cannot
  sit inside a paragraph; a line with no dropdown keeps its paragraph tag. Each dropdown's
  summary carries hidden words naming its version ("CVSS 3.1 score"), so a screen reader can
  tell two apart, and a reasoning no entry carries sits in the same score grid, labeled by
  version. The label above the report adds that the reasoning moved under each assessed
  score. The IoC table's Context column renders with its own widths (it yields to the
  Indicator column, so an address does not break mid-octet at 1280 px), the published lists
  under it render as a bulleted list with working links, and the fold reads "Show all 2
  indicators and 1 published list" ("Show 1 published list" when that is all there is).
  Desktop only, as every report page.
- **On a story card** (daily and weekly the same), the chip of each CVE with a report is
  itself the link to its report: solid teal, ending in a Report tag. Under the
  chips, two label and value rows give the report's Exploitation Status and Zero-Day
  (since 2026-11-12; until then one line gave the status, the zero-day answer beside the
  chip and the report's date); with more than one report on the card, each CVE gets one
  row of its ID, chip and Zero-Day. Nothing else of the research rides
  on the card: no research grade, no capture dates, no items since the capture. History:
  on 2026-11-03 a separate white Report chip went after the CVE chips; on 2026-11-04 the
  analyst found it blended in with the tags, repeated the CVE ID on cards with several
  IDs (so one card read Report CVE-... beside the same ID), and asked for the
  Exploitation Status on the card, so the ID chip took the link.
- **In the side column**, above the CISA KEV panel on the daily and weekly pages, a
  Recent reports panel: the five newest reports, each with its date, CVE, title (the
  product for an unpublished one), Exploitation Status up to its first comma and Zero-Day, linking
  the report, then a link to the list of every published report and, with the layer on and
  any unpublished, one to the desk. From 2026-11-01 to 2026-11-02 each story card whose CVEs had research carried a LOCAL
  ONLY box (grade, report and capture dates, Read the report, an amber line for items
  since the capture), on the weekly cards too from 2026-11-02. It came off the cards on
  2026-11-02 because it put private working notes into the reading view and repeated
  what the desk already shows: the grade, the report and the story are in Research on
  file, and the items since the capture are in its Behind the coverage rows.
- **One look for the Exploitation Status (2026-11-12).** The analyst asked for the
  status to look the same on the desk, the daily and weekly views and the reports.
  Every place that shows it (the card's status line, the Recent reports panel, the
  Reports index, the desk's Research on file table with its Behind the coverage rows,
  and the report pages) uses `issue.status_chip`: the grade word as a chip in its
  grade's color (Confirmed solid in the exploited lane's color, Reported a lighter solid
  orange with dark text, Suspected a pale tint in the probing lane's color, No Known
  gray), and any other text after it in muted text beside the chip. The zero-day answer
  first sat there too, muted beside the chip; since the same day it is a field of its own
  (next entry), and the reports themselves write it as a Zero-Day bullet. Text that does not open on a grade, such
  as 'not stated' or 'not read', is muted text with no chip, so it never reads as a fifth
  grade. Published reports
  hand the cards, panel and index the report's own rating line (`reportpages.write`), not
  the README index's bare grade word, so a CVE reads the same on every page. Before
  this, only the report pages and the desk's Research behind the coverage rows had the
  chip, and those rows showed 'Confirmed; not a zero-day' as a gray chip.
- **Reported chip redrawn for color blindness (2026-11-12).** The analyst, who is
  partly color blind, could not tell Reported from Suspected: both were a pale tint with
  colored text at almost the same lightness, differing only in hue (orange against
  amber), which red-green color blindness flattens. A design review measured it (light
  theme text CIEDE2000 0.9 apart under simulated protanopia) and offered three
  directions; the analyst picked a solid Reported between Confirmed and the pale
  Suspected, so the four grades step down in strength without relying on hue: solid
  dark, solid mid, pale tint, gray. Light theme Reported is `#EFA67A` with `#3B1600`
  text and a `#C9682F` border (8.0:1); dark theme Reported is `#B08166` with the
  panel's `#18202A` text (4.8:1), a dimmer, softer orange than dark Confirmed, because
  the first dark draft, a deep rust with light text, read as more severe than
  Confirmed. The colors are the `--rep-fill`, `--rep-ink` and `--rep-line` tokens;
  Confirmed, Suspected and No Known are unchanged. Rejected on the way: strength dots
  inside the chip, a dashed unfilled Suspected, a hatched Suspected and an edge-marked
  Reported.
- **Light theme toned down (2026-12-01).** The analyst, reviewing in dark mode, checked
  light mode for the go-public review and found it "like a flash bang": white cards
  (`#FFFFFF`) on a near-white page (`#F3F5F8`). The light page is now `#D5DBE2` and
  cards `#E6EAEF`, so no surface is pure white and cards stand apart from the page by
  lightness (1.15:1, was 1.09:1); lines, notes, the lane chip tints and the desk's page
  tint (`#CDDCD9`) darken with them, and muted text is `#465261`. Every text token keeps
  at least 4.5:1 on its surface; the lowest are Reported exploitation text on the page
  (4.5:1) and on its own tint (4.7:1), so neither should get darker. The dark theme is unchanged.
  test_digest.py holds this: the light and dark blocks define the same tokens, the
  text pairs stay at 4.5:1, and cards stay apart from the page and the desk page. A
  brighter card (`#EEF1F4`) that separates notes and desk cards more was offered by the
  design review and left for the analyst to try. The workflow page,
  `docs/bugatu-workflow.html`, got the same tone-down the same day: page `#D5DBE2`,
  figure `#E6EAEF`, muted text `#465261`, and the tints, outlines, accent, Gemini and
  lane colors darkened with them. Code chips sit on the page and exit boxes on the
  figure, and both share one fill, so `#C9D0D8` is darker than both (1.12:1 on the page,
  1.29:1 on the figure). Outlines are `#707C89`, so the legend's unfilled swatches keep
  3:1 on the page. The lowest text pair is the teal eyebrow on the page (4.54:1), so
  neither should move toward the other. Its two dark blocks are unchanged.
  test_digest.py pins them and checks the light text pairs at 4.5:1, outlines at 3:1
  and the page, figure and chip separations.
- **Zero-Day its own field (2026-11-12).** The analyst had not seen that 'not a
  zero-day' was part of the Exploitation Status: it read as muted text beside the chip
  and looked off, and the card's status block took three rows (label; chip, answer and
  'report Nov 12', the date wrapping on a narrow card). `issue.split_status` takes the
  rating line apart into the grade, the zero-day answer (Yes, No, or none when the line
  gives no answer, such as a research grade or the README index's bare word, which is
  not the same as No), a Yes's dates, and any other text. `issue.status_chip` now chips
  the grade alone, and `issue.zero_day` gives the field's value: Yes in bold, No muted,
  so the two differ by weight and lightness rather than hue. Where it shows: the card's
  block is two rows, EXPLOITATION STATUS with its chip and ZERO-DAY with Yes or No, and
  the report date is gone from the card (it is on the report and in the Recent reports
  panel); the panel and the desk's Research on file table, Behind the coverage rows
  included, put ZERO-DAY and its value beside the chip
  (`issue.zero_day_pair`); the Reports index has a Zero-Day column; an older report's
  line under the title has a Zero-Day item, with a Yes's dates. Cards, panel and index
  show Yes or No alone and leave the dates to the report. The report's own Executive
  Summary bullet is unchanged, because the label promises Bugatu changes nothing else in
  the report; it would change only if the report skill wrote Zero-Day as its own bullet.
  The analyst asked for that the same day (report skill version 2026-11-12.5): the
  rating line now holds the rating word alone and a `- **Zero-Day:**` bullet after it
  holds 'No' or 'Yes, exploited ...'. Bugatu reads that bullet
  (`research.ZERO_DAY_BULLET`) into each report's `zero_day`, beside `status`, and the
  publish index gains a Zero-Day column that `published.parse_index` reads, so the
  rating line is no longer taken apart (`issue.split_status` is gone). The Executive
  Summary on a report page now shows the chip alone on its rating bullet and the
  Zero-Day bullet as the report writes it.
  A UI review of the first build found the chip spilling past the card on the weekly
  page's three-column grid (cards 236 to 269px wide from a 1380px window up), because the
  label column was sized to the unwrapped EXPLOITATION STATUS. The labels are now 11px
  with tighter spacing, a one-report block (`rep-status one`) lets its label wrap before
  the chip overflows (on cards under about 260px it reads EXPLOITATION / STATUS, still
  two rows of the grid), and a two-report block (`rep-status multi`) stacks each CVE ID
  over its chip and Zero-Day on a card under 300px (a container query on the weekly
  row). The card's ZERO-DAY label takes the status block's teal so both labels match,
  and the panel's gray label is semibold so it does not outweigh a muted No.
- **The desk**, written to `desk/index.html` inside the analysis folder, which a
  `.gitignore` there keeps out of that repo. It wears its own color, a teal masthead
  titled Bugatu / Your desk on a tinted page, so it is never mistaken for a page anyone
  else sees. First, since 2026-11-04, a priority test section: the newest issue's shadow
  priority marker, version 1 beside version 2 (the scorecard), for the analyst to test
  against what they would actually open. Every story either version puts at Investigate
  or Watch is a card with both outcomes, its reasons and each CVE's scorecard rows
  folded; stories whose versions differ come first and are flagged; stories Read only in
  both are counted, not listed; unlinked items at Watch or Investigate are listed apart.
  It reads the saved issue only, and no public page shows any of it (see "The priority
  marker, in shadow mode"). Then two tables. Candidates for research: the week's triage
  lists without the CVEs that have research, one row per story in lane order, with the
  lane, a checkbox per CVE, the item count, a pointer where another CVE of the same
  product has research, and the story's headlines folded into a full-width row under it
  (a button opens it, since a details element cannot span table columns). A story titled
  only with its CVE ID also shows its newest headline under the title, and the triage
  request names the CVE by that headline (since 2026-11-04). Since 2026-11-18, stories
  titled only with their CVE ID that hold the very same items share one row: a post naming
  several CVEs and no product opens a bare-ID story per CVE, and one Rapid7 ONLYOFFICE post
  had made five identical cards (the row reads 'CVE-x and 4 more', named by its own first
  CVE). Stories named for a product never share a row, even when one article opened them
  all, so a triage request never labels a CVE with another product's name. The folded
  rows open by button only, with the page script; the browser's find does not search
  them while they are shut. Then Research on file, every CVE with research,
  where the report's date (linked to the report) and its status (published, not published
  or on file) sit in separate columns (since 2026-11-03). Its first rows, under Behind the
  coverage, are each story whose research CVEs have items dated after their capture, oldest
  capture first: a story row with its reasons (and, for a published report, that an update
  would leave the cve-reports copy behind, or that it is already behind when older than
  its research) and a button for its leads, then a row per CVE carrying its update
  checkbox, each with the report-change check's reading under it (since 2026-11-23, see
  below), then the folded leads, which open below the tick boxes so they never push them
  down. A shared candidate row links each of its other stories under its title (Also on
  Bugatu as ...). Everything else on file follows, newest capture
  first, so each CVE has one row. Until 2026-11-18 Behind the coverage was a section of
  cards of its own above the candidates, and the candidates were cards; the analyst picked
  the tables to save space from a review of the desk. The contents list keeps the Behind
  count under Research on file. Ticking rows builds
  one request in a tray at the foot (an update request per research CVE, its leads
  labeled as leads, and one cve-batch-triage line for ticked candidates); Copy the
  request puts it on the clipboard. Pasting it into Claude Code is the approval:
  nothing here runs research, which costs about 130k fetched tokens a run. A story
  leaves the desk on its own once its research is captured after the items that put
  it there; nothing expires and nothing needs clearing by hand. Above the sections
  (added 2026-11-02), an amber line names every report older than its research,
  published ones first, each linked to its row in Research on file, where the report
  status cell is marked too. It carries no checkbox: regenerating a report, and republishing a
  published one, stay the analyst's call. The masthead count does not include them.
  How this page works, under the tables since 2026-11-18 (it was a right-hand column,
  which left the tables half the screen and broke CVE IDs across lines), says the
  research and reports are AI-drafted and not reviewed, and that the lane (the outlets'
  and CISA's wording) and the grade (the primary sources) are shown side by side and
  never reconciled. The desk alone drops the third column (`body.in-desk .layout`); the
  issue and report pages keep theirs.
- **Each report** rendered as a page in Bugatu's look at `desk/reports/CVE-<id>.html`,
  shown as written, with its Timeline, Indicators of Compromise and Sources folded, its
  CVSS row moved into the block of facts under the title (as on the published report
  pages), and a column of the story's items since the research was captured.

Items since the capture come from `stories.json`: an item counts when its date there
(its publication date, or the run day when the feed gave none) is after the research's
latest capture date, the newest of the sidecar's Captured dates and the file's date
line (dates in a parenthetical note on that line are not captures). Such an item is one
the research could not have read. Captures carry only a day, so an item dated on the
capture day is left out; an older item Bugatu only listed later is left out too, since
the research's own searches could have found it. Links are the feed's own, not the
lower-cased key `stories.json` keeps. That is the honest staleness
signal: page fingerprints change on counters and widgets wherever the research skill's
capture record has no rule to set them aside, and a story's new items say
the coverage moved. A page "the research already cites" is one whose URL is in the
research file or its sidecar; coming up in the coverage again after the capture means
it may have been revised, not that it was.

**The report-change check** (since 2026-11-23, `change_check.py`). Most
rows behind the coverage are more outlets restating what the research already holds, and
a row with a fact that would change the report looked just like them. Under each CVE row
Bugatu now prints one reading, by rules alone: no model, no fetch, nothing written, and the
same reading on every replay of a day.

- **Likely to change the report: <field>.** Four kinds of news count, each naming the item
  (outlet, date, headline) and quoting the words that matched and the report's own words:
  - Fix news against a gap the report says is still open: an item naming the unpatched CVE
    (a second CVE the report names), the report's own CVE when no release carries the fix
    (Apache Axis), or a named product still waiting (a browser on the same engine, a
    downstream build, an embedded image), with a fix word and, in the same sentence, words that the fix is coming
    ("Readies", "Coming", "scheduled", "expected", "to release") or that it shipped
    ("released", "now available", "fixed in", "Vulnerabilities Patched", a research team's
    "(FIXED)", or a headline verb with an object: "PHP Fixes 7 Critical Flaws"). A fix word
    with a negation or a condition next to it ("No patches yet", "has not been fixed",
    "Won't Get Security Patches", "when a fix is out", "Patch Fails") is not fix news; a
    negation elsewhere in the sentence ("Patches ... Without User Interaction") does not
    matter. A bare noun ("Fixes expected") is never "shipped". The reading says "coming" or "shipped" only from
    the item's own words. The field is the report's fix section: Fix and Its Gaps, or Patch
    Availability in report layout 2026-11-19.2.
  - Bypass wording ("patch bypass", "incomplete fix") when the sidecar's bypass fact is
    false. "Authentication bypass" names the flaw, not a bypass of the fix, and does not count.
  - Attacks or probing above the research's Exploitation Status: Bugatu's own lane note on
    the item ("Read as a report of attacks", "Read as probing"), or, since the saved issues
    keep that note on only some items, Bugatu's lane word rules (`lane_detail`) run on its
    headline and feed summary, against No Known or Suspected. Without the word rules a
    replay missed attacks that the saved notes did not mark.
    The word rules never overrule Bugatu: an item with any "Read as" note or an
    "AI second read" verdict keeps that answer, and CISA KEV rows, relay posts (Dark Web
    Informer) and X posts read through a Nitter mirror raise no reading at all, as they move
    no lane (the row counts the posts it left out). A KEV listing after the capture counts
    only against No Known, and the reading says the listing is not evidence by itself.
  - Exploit code the research does not list: Metasploit wording (a Rapid7 wrap-up naming
    the CVE) when the sidecar has no Exploit Code label, PoC wording when it has neither an
    Exploit Code nor a proof-of-concept label. No dated module reading exists to use instead.
- **May add detail.** The same kinds of news where the research already holds the answer
  ("the research already rates exploitation Confirmed, so the rating cannot rise", "the
  report does not print KEV listings"), fix news the report names no open gap for, and a
  fix item matched only on the report's product that names no CVE: it may be about another
  flaw (The Hacker News on PHP, Oct 26), so it never reads as Likely.
- **No sign in the headlines and feed text.** Never "no change": the check cannot read the
  articles, so No sign is not a reason to skip a row.

An item counts for a CVE when its headline, feed summary or a Bugatu note saying where the
item printed it ("CVE-... in the summary", "... from the article text") gives the CVE ID or
the flaw name the research uses (the quoted name in the research title, such as
"acme2shell"); an item naming only the product, a flaw name another story's CVE borrowed, or
an item that only sits beside the story ("Also in Acme2Shell") does not. Fix news also counts an item naming the CVE a gap names. The report's open gaps
are read from its wording: the Executive Summary's 'Does the fix end it' bullet and its
sub-bullets in the layouts before 2026-11-19.2, which the frozen reports keep, or the Patch
Availability section after it. A gap on branches out of support ("no longer supports",
"past end of support", "older than") is permanent and never counts. The check reads the
same leads as the CVE's update request, the saved headline, feed summary and notes; it
does not read the articles, the pages they link to, or what the AI second read fetched.
A lead whose saved issue is missing is skipped and counted ("5 leads could not be read").
Research with no sidecar is read from its report alone, and research with no report from
the research alone; each row says which. A CVE in two stories has one reading, from the
leads of both, shown and counted under its first story, where its row is. The story row
sums up the Likely CVEs and their fields, and the section heading counts the stories likely
to change a report. A CVE's Likely reasons go into its update request ahead of its leads,
each as the lead's outlet, date and link and what Bugatu's rules read, labeled as flagged
from headline and feed wording; the request never carries a headline's, summary's or
post's words, since a headline that closed its quote could pass as Bugatu's own note in
text pasted into Claude Code (security review, 2026-11-23). Every link in the request,
the leads' lines included, is printed only when it is a plain web address with no spaces
or quote marks, and is otherwise left out with a note. The desk still quotes headlines,
escaped. Rows, their order, the checkboxes and the masthead count are the same with
the check on or off (`Layer.check_changes`).

What it leaves out, each needing new scope: a new attack target for research already
Confirmed (attacks on a new kind of device show as May add detail), a
downstream vendor's fix where the report named no gap for that vendor (Google Brotli's
Apple fixes, Nov 11), vendor confirmation lifting Reported toward Confirmed (Bugatu's
readings top out at Reported), retractions, a new related CVE, and a sidecar field for open
fix gaps, which would let the check read a field instead of report wording. A gap on a
product reads as Likely only when the item names the product as the gap does, every one of
its first three product words ("VMware SDDC", not just "Manager"; any one of "Yocto,
Buildroot or OpenWrt"), and a related issue with no number only when the item names two of
its words ("SIP INFO", not "SIP" alone); one whose subject names no product ("One affected
line", "several") never does, and fix news against it may add detail. A gap on the
report's own CVE ("No Axis 1.x release carries the fix") needs the item to name that
product too, so another vendor's fix for the same CVE does not close it. A gap that shares
a clause with an out-of-support phrase is dropped with it (Apache Axis's Confluence lines
still in support); such a gap could only add detail, as its subject names no product.

`--update-queue` and `--leads CVE` print the same queue and leads from saved state,
fetching nothing. `--leads CVE --urls` prints only the research-team pages, one per
line, for `update_plan.py --known` in the research skill's update mode, which says
which the file already holds.

A report is older than its research when the research's latest capture date is after
the report's own date (`research.stale`). The report's "sources captured" line is not
the yardstick: research dates its file on the research day, which can be a day after its
source captures (research on the 21st from sources captured on the 20th, and a report
dated the 21st), so that line would flag a report written from the newest research. A report written the same day as its research counts as current.

Not built yet, by choice: any input to the priority marker, whose design is the
analyst's.

## Stories

Items link into stories: one flaw or campaign each, carrying every key it has picked
up. A story's keys are CVE IDs, advisory IDs (ZDI, GHSA, PYSEC, OSV, MAL, RUSTSEC,
RHSA/RHSB, vendor advisory numbers) and names. An item joins a story in one of four
ways, and the digest notes on the item which one it was:

| Join | What matched | Note on the item |
|---|---|---|
| key | a CVE, advisory ID or name the story holds | the key, when it was only in the summary; "X from the article text" when only the article named it |
| product | the product of a KEV entry in the story, in the headline or summary (a name under five characters, like PHP, in the headline only); also, in the headline only, its vendor and product with a trailing packaging word cut, such as 'Cisco Expressway' for Cisco's 'Expressway Series', when the entry was listed between 7 days before the item and a day after it (since 2026-11-23) | "matched on the product name X" |
| loose | vendor and product, on an item with no key | "loosely matched on X" |
| KEV write-up | the vendor of a KEV entry in the story, in a headline that names CISA or KEV and reports exploitation within a week of the listing | "Matched on CISA's KEV entry for X" |

**KEV product short forms** (since 2026-11-23). CISA lists products with words like
'Series', 'Software' or 'Appliance' that headlines drop. On 2026-11-23 SecurityWeek's
'SAP NetWeaver, Cisco Expressway Flaws Exploited in Attacks' joined only the SAP
NetWeaver story, because the Cisco story knew only 'Expressway Series', so the two
outlets on the Cisco listing were two rows. A story's KEV product now also matches as
its vendor and product with trailing packaging words cut ('Series', 'Software',
'Firmware', 'Appliance', 'Device', 'Switch' and their plurals): 'Cisco Expressway'
(`kev_short_terms`). Words that are part of what the product is, such as 'Server',
'Gateway' or 'Manager', are never cut, since 'Media Server' cut to 'Media' names nothing.
The vendor stays in front, so a bare model number ('DGS-3130') never matches by itself, and
a product that cuts down to the vendor's own name ('Wazuh Server') makes no short form,
nor does one ending in a bracket ('Cisco Adaptive Security Appliance (ASA)').

A short form is weaker evidence than a full KEV name, so it joins on less:
- In the headline only. A summary naming 'Cisco Expressway' in a list of the week's
  flaws joins nothing, and a KEV write-up that names the product only in its summary
  stays a KEV write-up join.
- Never on the start of a longer product: 'Cisco IOS' does not match 'Cisco IOS XE',
  'Cisco IOS/XE' or 'Cisco IOS xe', where the next word is an edition or model (capitals
  or digits, or a known edition in any case), nor 'Cisco Adaptive Security Device
  Manager', where a word naming a kind of product follows within two words. Flaw and
  protocol words such as 'RCE', 'CVE', 'zero-day' or 'SSH', and a version number, after
  the product do not count as editions.
- Only when the KEV entry was listed between 7 days before the item and a day after it,
  as for a KEV write-up, because 'Cisco Expressway' a month later is news about another
  flaw.
- It never teaches the story the item's other keys. An item with a CVE of its own opens
  its own story and also sits on the KEV story's card, as a soft join: it is news of
  another flaw beside the listing, so its wording never moves the KEV story's lane or
  its saved outlets, even on a later day when it is the story's only item (a KEV entry
  drops out as seen after its first day), and it does not count as the story being
  active for the vendor join's 14-day window. The 2026-11-23 code and security reviews showed a headline's CVE
  otherwise staying on the KEV story for good, and its attack wording moving the lane.
- News items only: social posts and the 'First posted' line still match a story's full
  terms.

It is used for matching only: the story keeps its KEV terms and its title. A short-form
join from an item with no key of its own is a product join, not a soft one, so its
headline's wording counts toward the
story's lane and its saved 'exploited_by' outlets, and a KEV write-up on the same story
then counts as more coverage. Run over the full catalog on 2026-11-23, the rule made 37
short forms from 1,790 entries. A replay of Nov 2 to 23, comparing every row, card note
and saved story with master's, changed only the Nov 23 Cisco card: SecurityWeek and
BleepingComputer on one card, and SecurityWeek in place of BleepingComputer among the
story's saved exploitation outlets.

Items none of these link can still share a card: the model may group them, and code
keeps a group only on terms found in every item (see "AI groups" below).

**Names.** Coined names are detected by pattern ('PHP2Shell', 'Click2Shell'), because
the press names a flaw days before an ID exists. A quoted phrase becomes a name once a
second headline repeats it ('Silent Train'), if it looks like a name: two or more words,
a digit, or mixed case inside a word ('SignDrop'). A lone quoted word ("Critical",
"Vulnerability") is emphasis, and a phrase whose headlines carry different CVEs, or
name different vendors, joins none of them: before 2026-11-25 one headline quoting
"Vulnerability" could put two unrelated CVEs on one story. Any name seen this run, or
held by a saved story, then keys every item that mentions it, which is how SANS ISC's
'(Reliable)? php2shell exploitability' joins. A quoted phrase, whether quoted this run
or held by a saved story, is held tighter (since the names build P3): it keys only an
item whose headline names it (in any case), never one that names it in the summary
alone; an item carrying IDs only when one is the phrase's own (the IDs its headlines or
its saved story hold); and an item with no ID that names a vendor or product only when
the phrase's own items name it too, product by product (a Cisco IOS XE headline does not
meet a Cisco ISE story). A phrase a saved story holds is judged against that story even
when headlines quote it again today, a word the coined pattern leaves out ("PowerShell",
"WebShell") counts as a quoted phrase, and an item joined by quoted phrases alone
teaches its story nothing. Before that, a weekly column quoting "Zero Day" put
a Fortinet CVE, an Ivanti CVE named in a summary and ID-less Ivanti and SonicWall
headlines on one story, and the saved phrase went on doing so for 30 days. A quoted
phrase becomes a key only when headlines from two different outlets print it, and a
quoted phrase that is only a flaw or attack term from the scope lists ("Zero Day",
"SQL Injection") never does, since ordinary headlines print those words (since the
names build P4, 2026-12-01). A story a quoted phrase opened with no ID takes a CVE only
when headlines from two different outlets pair the phrase with that one CVE, name a
vendor or product the story's own items name, and no other story holds the CVE already;
a phrase the register holds with IDs takes no other. A single headline naming the
phrase beside a CVE opens its own story.
A known name is an exact key, so it keeps an item that
the scope gate would otherwise leave out for naming no flaw class.

The names list in `keys.json` (`named_flaws`) holds one object per name since
2026-11-25: its kind (flaw, technique or attack), its IDs once checked, and optional
variants and `case: exact`. A name matches as a whole word, the longest listed name
first, and a variant keys under its entry's name ('Sha1-Hulud' keys Shai-Hulud 2.0). A
`case: exact` name, an ordinary word or a place, matches only as written: 'a terrapin
of a bug' is not Terrapin. A sequel marker straight after a name (a number from 2 to 9,
or '2.0', 'V2', 'v3') stops it, so 'Citrix Bleed 2' never keys Citrix Bleed, unless a
bare number is a count: a plural unit or population after it ('Log4Shell 4 years
later', 'MongoBleed 87K servers', '3 flaws') or a hyphenated one ('3-year anniversary')
leaves the name keyed, and so does 'Citrix Bleed 2 years later' when 'Citrix Bleed 2' is
listed too. 'Citrix Bleed 2 flaw', singular, and 'Citrix Bleed 2 exploits released' are
the sequel: exploits, PoCs, patches and attacks are not counts. The coined-name pattern takes the marker
into the name ('CitrixBleed 3', 'Log4Shell 2'). The headline and the summary are read
apart, so a summary opening '3 things to know' is no sequel. The same rules hold
wherever a name key is matched: the quoted-phrase rule (a quote around a listed name
adds nothing), the known-names pass, the story title count, the priority marker's
readings and the post match. Before 2026-11-25 a listed name matched as a lowercase
substring, so 'Citrix Bleed 2' keyed Citrix Bleed. The run checks the list before it
locks or fetches (`check_keys`): a plain string entry, the old shape, a bad kind, IDs
that are not CVE or advisory IDs or have no `checked`, a date that is not a real date,
stray spaces, or a name or variant listed twice stops it with exit 2 and a note on the
Desktop. A `case: exact` entry may list another casing of itself as a variant.

**The seed and the curated bind** (since 2026-11-25). The list holds 140 names: the 14
classics with their checked IDs, and 126 names from the analyst's look-back of November
2025 to November 2026, each read against its source and approved by the analyst (the
test fixture `fixtures/names/approval.json` lists the approved, left-out and boundary
names). A
listed flaw or technique name with IDs belongs to the one story holding any of them:
`link_stories` binds it there before any item could teach it, and again after each
learning pass until nothing changes, whether or not an item names it that day. Bugatu
titled Fragnesia's story Linux Kernel, and no Nov 25 item printed the name; the story
now holds Fragnesia, and its card says where the name came from, right under its chips
with 'Known as' as a muted label, like 'Also called': "Known as Fragnesia: named by
William Bowling (Zellic), May 13 (from the analyst's names list)." (It sat first in the
card's list of reasons until the first-run check of 2026-11-29 found it below an AI
summary that could name another flaw.) A card prints a 'linked to this story' line only
for a learned key the story still holds: a stray key the clean-up on load takes off
comes back with its learned record while no story with an item that day holds it, and
its line no longer prints. Its KEV listing waits beside the story in `kev_parked`, never
in `kev`, so it dates no KEV chip and reaches no marker text. It is saved in `kev` with
the story's own listings for the next run to hand on, and since a listing only ever sits
on the story holding its CVE, every load parks a saved listing whose CVE the story does
not hold, even after a names list edit stops the drop. Readers of saved records take a
story's own listings through `held_kev` (the roll-up record; the desk's same-product
research does the same). A bound name is saved in the story's
`bound` list and left out when the next run loads the story and when a social post is matched against a quiet
story, so the bind gives it back only while the list still gives the story one of its
IDs: a corrected or removed entry takes effect the next day.

The rules for listed names were approved by the analyst on 2026-11-25, after the second
review round of P2, which brought P5's two guards forward. What the checks assert after
every run (`test_names_p2.py`'s grid, every pair of items in both orders under both
priors, and its named cases):
- A story holding a listed attack name (a campaign, a worm, an exploit kit, Silent
  Train) holds no CVE or advisory ID, and an item joined by one teaches nothing.
- At most one story holds a listed flaw name, and every one of its IDs that an item
  printed beside it sits in that story. An ID no item prints beside the name can still
  open a story of its own: the list alone does not carry IDs (a later step, not built
  yet).
- A story holding a listed flaw name gains a foreign ID only from an item printing it
  beside one of the story's own IDs, never through the name, a product term, a coined
  name or a CISA listing: 'New Linux flaw Pipe2Shell (CVE-2026-55555) disclosed weeks
  after Fragnesia' sits on the Fragnesia story and teaches it neither Pipe2Shell nor the
  CVE; 'GateBleed: CVE-2023-4966 and CVE-2026-7777' gives GateBleed CVE-2026-7777 and
  Citrix Bleed its own ID; 'Linux Kernel CVE-2026-55555 exploited' opens CVE-2026-55555's
  own story instead of joining the Fragnesia story by the words Linux Kernel (so on Nov
  20 The Hacker News's KVM flaw has its own row); and CISA entries for one product added
  the same day group only when they share a listed name or neither has one, so
  Fragnesia's CVE and another kernel CVE listed together stay apart. The rule covers named
  stories only: a product story that holds no listed name or ID still collects other
  CVEs' coverage by its product term, as before.
- The same holds for what saved stories learned before P2: each run checks a saved
  story's learned records on load and leaves out a key learned through a listed name it
  is not listed under, or by product or a made-up name on a named story, with its KEV
  listing. On Nov 25 that frees Check Point CVE-2026-123039 and two PHP CVEs from the
  PHP2Shell story and the KVM and TCP CVEs from the Linux Kernel story; the next item on
  each opens its own story. A key with no learned record stays.
- A product join teaches a named story no new name: 'Linux Kernel RootShell exploit
  released' no longer gives Fragnesia's story the name RootShell.
- An item joined to a story by listed names alone teaches only those names' IDs.
- A story holding a listed flaw name's IDs, and no other story holding them, holds the
  name; its card shows Known as exactly when it holds the name and one of its IDs.
How: an item may teach a listed flaw name only to a story holding one of its IDs when no
other story holds any, and a listed ID only to a story holding its name or another of
its IDs. An item no story claims opens a story under a listed name with the IDs it
carries that are the name's own; its foreign IDs open their own stories, and printed
only beside foreign IDs ('Citrix Bleed returns: CVE-2026-7777') the name opens nothing.
Items carrying an ID open stories before items carrying names only, so a name-only
headline read first in a run no longer keeps the name from the CVE's story. Across days
it still can: a name-only story saved yesterday holds the name until it goes idle (a
later step of the names build, not built yet, is planned to fix this). An item claimed by one story does not open stories for the keys it may not
teach it that day. A name the list gives no IDs is learned as before.

A listed name with IDs titles a card only when one of that day's items names it or
carries one of its IDs (the analyst, 2026-11-25). On Nov 20 the Linux Kernel story's
items were a KVM flaw and NGINX bugs joined by the product name, and a card titled
Fragnesia over them would read as naming one of those; it keeps the title Linux Kernel
and still shows its Known as line. Since a story's variants fold into one entry, the
Brotli story's three names became one, Node2Shell, which it takes as its title in place
of the product on days an item names it.

**IDs from the article text** (since 2026-11-11). Keys come from the headline and feed
summary, and some outlets leave the ID out of both. On 2026-11-10 BleepingComputer,
SecurityWeek and The Register covered the eighth Chrome zero-day of the year; none of
the three summaries named CVE-2026-125350, all three articles did, and the card read
"No CVE id in coverage", grouped by vendor and product only. The next day The Hacker
News's summary and CISA's KEV entry opened the CVE's own story, and the three stayed
on the vendor card beside it, since stories never merge. So before the build the run
links its items once, fetches the article page of every new item in a story grouped
by vendor and product alone, and reads the CVE each article is about: the ID it names
first, within its opening 1,000 characters, and more often than any other ID. A tie
gives none, and so does an ID first named further in: The Hacker News's Synology
ransomware piece of 2026-11-03 never gives the DSM flaw's ID and names one CVE, an
older QNAP flaw, 2,369 characters in. When the story's articles that give an ID do not
all agree, none of them keys. The real build then keys each item on its ID the way an
ID in the summary keys it, never counted against the bulletin cap (SecurityWeek's piece
lists the year's seven earlier Chrome zero-days), and the item carries the note "X from
the article text". The reading is saved in the run's inputs under `article_ids`, one
entry per fetched link with the ID or the reason there was none, so a replay reads the
same IDs and fetches nothing; issues saved before 2026-11-11 have none and replay as
they ran. A failed fetch costs that item its ID only. Over the 2026-11-02 to 11 issues
this would have read ten pages in all and keyed the Chrome card alone. `--triage-list`
and `--watchlist` do not run it.

Since 2026-11-12 the run also reads the article of every item that no story holds, has
no ID in its feed text, and describes attacks or probing, each as a group of one. On
2026-11-11 SecurityWeek's 'Recently Patched Barracuda Vulnerabilities Exploited in
Attacks' and, the day before, BleepingComputer's 'Hackers now exploit critical Barracuda
ESG flaws to gain root access' sat as rows under Reported exploitation, while the
Barracuda ESG story (CVE-2026-116606 and CVE-2026-111560) stayed under New flaws with a
KEV listing as its only attack signal, since a listing moves no lane. Barracuda is not a
vendor in keys.json, so neither the vendor join nor the KEV-news join (which needs a
CISA mention) could reach the story, and even a vendor join is soft and never moves a
keyed story's lane. SecurityWeek's article names CVE-2026-116606 first, so with this
reading the row joins the story on its ID and its wording moves the story to Reported
exploitation; BleepingComputer's article names no one CVE first and stays a row. Over
the 2026-11-02 to 12 issues this reads 27 more pages (0 to 6 a day) and gives 4 IDs:
CVE-2026-97229 for BleepingComputer's Alpine Linux GitLab piece, CVE-2026-58115 for two
Node-RED pieces, and the Barracuda one; the rest name no one CVE first.

**Learning.** A story learns a new key only from an item that resolves to exactly one
story. The Hacker News named PHP2Shell beside both CVEs CISA had just added, so the PHP
KEV story learned the name, and 24 items from 11 sources joined it on the 2026-10-22 to
29 feeds. BleepingComputer called the Brotli flaw Node2Shell, Broccoli2Shell and
HTTP2Shell in one summary that named Brotli, so the Brotli story learned all three.
Each learned name is printed under the story with the source and date it came from.

Learning runs each time a story opens, not only after every story has. On 2026-11-18
The Hacker News opened the CVE-2026-114938 story with the ID alone, Rapid7 named it
beside 'Java4Shell', and BleepingComputer's 'Critical Java4Shell flaw' named the name
alone. With learning held until the end, BleepingComputer's item opened a Java4Shell
story before Rapid7's taught the name to the CVE's, and every later item naming both
was listed under both: two cards for one flaw. Now Rapid7's item teaches the name
first, and the flaw is one story.

**No merging.** An item that resolves to two stories is listed under both and teaches
neither. 'Adobe Commerce PolyShell attacks ... as Brotli exploit traffic emerges'
carries Brotli's CVE and names PolyShell; a one-name-one-CVE rule would have made
PolyShell an alias of Brotli. Stories never merge with each other. A wrong link can
still cost more than one item: an item that joins on a product name brings its own
CVE as a key, so later coverage of that second flaw joins the same story. On
2026-10-31 BleepingComputer's Linux kernel MPTCP flaw (CVE-2026-98432) joined the
KEV story for CVE-2026-46300 on the product name Linux Kernel, which filed it in that
story's lane, then Exploited in the wild. The item carries the note "Matched on the
product name Linux Kernel", so the join is visible, but the story now holds two flaws.

**KEV.** Entries with the same vendor, product and date added open one story: CISA
added both PHP2Shell CVEs on 2026-10-26. A KEV entry keys on its own CVE only. The
Linux kernel entry added 2026-10-28 names both PHP2Shell CVEs in its description
because the flaws were chained, and keying on those would have filed the kernel under
PHP2Shell.

**Loose stories.** Coverage with no key that names a vendor and product ('Fortinet
FortiWeb') opens a loose story keyed on that pair, marked "Grouped by vendor and
product only, so read the headlines", and joins a keyed story instead when exactly one
story in the same run already holds that pair. A vendor alone never opens a story: on
the 2026-10-22 to 30 feeds a 'Cisco' story held two firewall zero-days and an SD-WAN
flaw, and 'Google' and 'OpenAI' stories collected unrelated headlines. Those items are
rows marked 'No CVE id in this item, not linked to a story'. The price is that two
headlines about one flaw with no ID, like the two Cisco firewall zero-day reports, stay
two rows, unless the vendor has one attacked story with an ID for them to join (see
Beside the vendor's attacked story below).

**Vendors that are one product.** A vendor listed in `keys.json` with no products
(TeamViewer, OpenSSL, Redis) names one product line, so a headline naming that vendor
and no other joins the one story in the same run that is that vendor's: its KEV vendor,
or the vendor of an item only that story holds. The item carries the note "Loosely
matched on TeamViewer", does not count toward the story's lane, and never opens a story
of its own; with two stories of that vendor in the run it stays a row. On 2026-10-31
SecurityWeek's TeamViewer headline carried the CVE and The Hacker News's did not, so
one flaw showed as a story and a separate row. Vendors with products do not get this
join. On the 2026-10-30 feeds a Google Gemini benchmark piece would have joined the
Google Brotli story, the only Google story that day. (BleepingComputer's 'max severity
GitLab flaw' headline on 2026-10-31 joins its story another way: see KEV write-ups.) A vendor
whose name covers many products gets a product list instead: Drupal had none, and the
three Drupal Commerce headlines that day were three rows. With 'Commerce' listed they
key as 'Drupal Commerce' and form one story, while a headline about Drupal core stays
out of it. The saved 2026-10-31 issue was regrouped by hand after these fixes and the
KEV write-up rule below (the original is kept in the backup folder), so its page shows
Drupal Commerce, TeamViewer and GitLab as stories.

**KEV write-ups.** Outlets write up a KEV listing within days, often without the ID:
BleepingComputer's 'CISA says max severity GitLab flaw now exploited in the wild' came a
day after CISA listed the GitLab flaw and sat as a row beside the GitLab KEV story. An
item with no key now joins the story holding a KEV entry when the item names CISA or
KEV, reports exploitation, names that entry's vendor in its headline and no other
vendor, and the entry was added from a week before the item to a day after. Exactly one
story may qualify: two KEV stories of the vendor in that window, as after a Patch
Tuesday, leave the item a row. The CISA mention is what keeps the vendor's other news
out: the Gemini benchmark piece named Google while CISA's Brotli entry was days old,
but named no listing. The item carries the note "Matched on CISA's KEV entry for
GitLab" and does not count toward the story's lane.

**Beside the vendor's attacked story.** The press also writes up an attacked flaw
without its ID and without naming CISA. The 2026-11-09 shadow review found
BleepingComputer's 'SonicWall warns of new SSL-VPN MFA bypass flaw exploited in attacks'
(Nov 7) as a row under the SonicWall SonicOS story, both Zyxel GS1900 zero-day items
(Nov 5) as rows beside the Zyxel CVE-2026-107441 story, and 'Over 1,000 GitLab servers
vulnerable to ongoing RCE attacks' (Nov 2) as a row while the GitLab KEV story it
belonged to had last run on Oct 31. So an item with no key that names one vendor in its
headline and reports attacks or probing joins the one story that holds an ID, is that
vendor's (its KEV vendor, or the vendor of an item only it holds) and reads as attacked
(in KEV, or reported attacked today or on an earlier day). With no such story in the
run, the one such saved story active in the last 14 days takes it, and shows on the day
with that item. Two candidate stories join nothing. When the story's own headlines or
KEV entry name a product of the vendor, the item must name it too, in its headline or
summary: the SonicWall item's summary says 'SonicOS', while a Cisco firewall headline
stays out of a Cisco ISE story and 'Hackers backdoor Linux servers using trojanized CWP
web server' stays out of the Linux Kernel story, whose KEV entry names the kernel. The
item carries the note "Matched on the vendor SonicWall: no id, reports attackers at work,
and this is SonicWall's only attacked story". Like the other vendor and KEV joins, it
counts toward the story's lane only on a day when every item in the story joined that
way: beside SecurityWeek's keyed SonicWall item it counts for nothing, while on Nov 2
the GitLab item was its story's only item, so the story's lane reads it and
BleepingComputer is saved among the outlets that reported the GitLab flaw attacked. The
marker's reading of the CVE never counts it, since the item does not print the ID.
An item reporting no attack still needs a product key: with 'GMS' listed for SonicWall,
'SonicWall warns of unpatched flaws in end-of-life GMS software' joins the GMS story
loosely. Two items the rule leaves as rows: 'Alpine Linux rebuilds GitLab after attempted
RCE attack' names two vendors, and SecurityWeek's 'Cisco, WatchGuard Release Patches;
SonicWall Won't Fix GMS Flaws' names three.

**Tallies.** A headline that counts flaws by the ten or more ('948 Kernel Flaws',
'81 Firefox flaws, 948 Linux bugs', 'Over 200 Vulnerabilities') is research or a
bulletin, not one flaw, so it joins stories on IDs and names only, never on a KEV
product name or a vendor, as an item listing too many CVE IDs carries no keys. OpenAI's
GPT-6 Cyber research named 'Linux kernel' in its summaries and joined the Linux Kernel
KEV story on Nov 5, 6 and 7, which carried that story's KEV listing onto research news
and kept it at Watch on each of those days (shadow review, 2026-11-09). A single-flaw
headline still joins on the product name, and Brotli named in a summary still does.

**Later days.** A story with a CVE or other key also keeps the vendor and product its
own items name, saved among its keys as 'vendor:Drupal Commerce', so a headline with no
ID on a later day joins it, loosely, instead of opening a loose story beside it or
staying a row. The pair stays with the story while it is active, 30 days after its
last coverage, so a second flaw in the same product with no ID lands in the first
flaw's story, with the note "Loosely matched on Drupal Commerce". A pair two stories
name on the same day is kept by neither, and a pair a loose story already holds stays
with that story, since stories never merge. A headline that names more than one vendor,
by name or by one of its products, saves no pair: 'Java4Shell Flaw (CVE-2026-114938)
Enables Pre-Auth RCE in Jira, Jenkins, Keycloak and More' lists apps the Java flaw
reaches, and saving Jenkins would have drawn any Jenkins flaw for 30 days into the Java
story. 'Check Point gateways hacked via PHP2Shell to deploy VMware ESXi wiper' had saved
VMware ESXi to the PHP2Shell story the same way on 2026-11-14. Generic product words in
`keys.json` (Database, Java, Cloud) do not count as naming a vendor.

**Link cards, since 2026-11-19.** On 2026-11-17 Google Threat Intelligence Group's AI
Threat Tracker and BleepingComputer's article on it sat as two rows. Their feed text
shared only 'Google', which no rule keys and an AI group cannot safely join on, though
the article links the report. So an outlet's article that links a same-day research or
agency report joins it on one card, by code, with no model call (`link_cards`).
- **Reading the links.** Before the build, `article_links` reads the pages it needs:
  each research or agency report's own page, for its address after redirects and its
  canonical address; each news item the run reads anyway (the article-ID and second-read
  picks); and each news item whose headline or feed text names a same-day report's
  publisher, umbrella names included ('Google' leads to a fetch, never to a join).
  Links come only from the article paragraphs the second read keeps, so navigation,
  headers, footers, asides and short lines never count. Each is resolved against the
  page's address, only http(s) links to another site are kept, and at most 40 per page.
  The links are saved in the issue's inputs as 'links', so a replay joins the same items
  and downloads nothing. A run downloads each page it read once, shared by the article
  IDs, the link match and the second read; a page that failed is tried again by the next
  step that wants it. Pages are read only from public web addresses, redirects included,
  and a whole page has 30 seconds (the security review, 2026-11-20). An afternoon update
  reuses the morning's pages. It reads an article again only when a report from a
  publisher the article names arrived since, and then refreshes only the hidden name
  rule's names and phrases: the morning's links stay, and a failed read keeps the
  morning's record, so a live card never breaks over it. On the day the link match
  first shipped, an update over a morning saved without links builds no link card, so
  no row is marked as moved.
- **The rule.** An article joins a report when one of its links is the report's
  address, ignoring scheme, 'www.', query, fragment, case and a trailing slash. The
  report's address after redirects and its canonical address count too, which covers
  the SANS feed's diary addresses, but only on the report's own site and only when they
  end in the feed link's last path word, so they name the same post: a report that
  redirects to its home page, a locale page or a page of its blog list, or names its
  blog index as canonical, claims none of them, so an article linking that page joins
  nothing (the code and security reviews, 2026-11-20). An address told apart by its
  query (tracking fields aside) claims nothing either, since the address form drops the
  query; a fetched address with such a query is not saved at all. Both items must be
  unlinked and from the same day,
  on different sites, and the report must come from a research or agency feed, never
  CISA KEV. An article that links two reports joins neither and is saved as skipped.
  Two reports with one address form are nobody's target. Posts are never either side,
  and a report's links to an article count for nothing.
- **The card.** It shows the report first, noted "Original report", and is titled by
  the report's headline as written: only control, invisible or line separator
  characters, markup ('<' or '>'), a word that reads as an instruction to the summary
  model ('ignore', 'item', 'instructions'), or more than 160 characters send it to
  "<feed name> report", and SANS's date tail is cut. The title reaches the card
  summary's prompt outside the item fence, as an AI card's title does. The card
  says "Linked: BleepingComputer's article links to this report." Its ID comes from the
  report's saved link only, so an update or replay keeps it even when the report's page
  later fails to load. A link card is not saved as a story, and its items are never
  offered to the AI grouping. A replay of a day saved before the link match compares
  the AI offer without them, so it makes no new call; on a day whose saved offer was
  cut at the 40-item cap, items past the cap move up and that replay does call. Its
  lane comes from its items'
  own wording, as an AI card's does. When the report and the articles together make two
  or more outlets reporting attacks, the marker lifts an item from Read only to Watch,
  with a reason naming the report's publisher (the analyst's call, 2026-11-19). On the
  weekly page the row keeps the report's headline and carries a 'Linked to source' chip,
  told apart from 'Grouped by AI' by its words and its dark dashed edge. When the report
  is also the row's latest item, its link reads "Open the report" instead of repeating
  the headline.
- **The name rule, hidden.** An article also matches a report when it names the
  report's team by a full name or a capital acronym from the `publishers` table in
  `keys.json` (Google Threat Intelligence Group or GTIG, never bare 'Google'), holds two
  consecutive words of the report's headline, and the report is its publisher's only
  unlinked report that day. These matches are saved in the issue (`link_cards.shadow`)
  and logged, and join nothing. They will be shown only if two weeks of them hold no
  wrong match.

**AI groups.** What no rule links can still be one incident: on 2026-10-31 four
outlets' pieces on the trojanized Claude Code extension had no ID, and a key for them
would have joined an unrelated Anthropic story. So after the rules, the items left
unlinked go to the model in one call (up to 40, oldest first, headline and feed text).
It proposes groups of items that report the same incident, campaign or flaw, each
with one to four terms the items share. Code then keeps a group only if it has two
or more items, no item is in two groups, no term is under three characters, at least
one term is more than a word for a kind of news ('flaw', 'exploited', 'zero-day' and
the like), and its terms are found as whole words in every item's own headline or
feed text. Until 2026-11-23 one missing term dropped the whole group; that day the
model grouped The Hacker News, BleepingComputer and SecurityWeek on the GL.iNet cloud
flaw with the terms 'GL.iNet' and 'GoodCloud', BleepingComputer's feed text never said
'GoodCloud', and the story stayed three rows. Now a term some news item lacks is left
off the card when most of the group's news items hold it ('GoodCloud' was in 2 of 3),
and the group stands on the terms every news item has, as long as one of them is a
name (it has a capital letter or a digit) that is more than a word for a kind of news.
Otherwise the group is dropped as before, so a two-item group still needs every term in
both: 'Fortinet' and 'FortiWeb' over a FortiWeb item and a FortiClient item is dropped,
not kept on 'Fortinet'. These guards are the analyst's, chosen after the code and
security reviews of 2026-11-23. A card that lost a term never lifts its items from
Read only to Watch, and a model title naming the term left out is not kept, so the
card is titled by its terms. The term left out is saved in the issue's
`ai_groups.dropped_detail` with its reason, marked `term`, and is not counted as a
dropped proposal; the saved group is marked `trimmed`. The prompt still asks for terms
every item holds. A join to a card already made at an afternoon update keeps the strict
rule: an item missing one of the card's terms does not join it.

To regroup a day already made after a grouping rule change, replay it with
`--replay DATE --regroup`. Only DATE is regrouped (one model call); the days after it
keep their saved groups unless their own offer changed. A changed card can also redraft
that day's card summaries and the week in brief. A day with an afternoon update keeps
its update rule and is not regrouped. The day is stamped `regrouped` only when the new
call's groups were used.

A kept group is a card labeled
"Grouped by AI on shared terms: Claude Code, Cursor. Read the headlines." Since
2026-11-19 the model also gives each group a title naming what
was hit: the affected product, component or service, else the campaign, malware or
report. Code keeps it only when it is a run of words found as a whole in one member's
own headline, up to 6 words and 60 characters, with trailing words for the kind of
news ('flaw', 'vulnerability', 'releases') cut, and prints it as that headline spells
it (`summary.group_title`). The span check proves only where the words came from, so
the reviews of 2026-11-19 added four more. The title uses only letters, digits and the
punctuation names use: no markup, since the title reaches the 'Story:' line of the
card summary and the week brief outside the item fence, and no zero-width or
direction-changing characters. Its first and last words are not words like 'with' or
'to', which cut a phrase. It holds no word for what happened or an instruction
('exploited', 'hacked', 'says', 'ignore'), since a cut span can reverse its headline
('no evidence Citrix Bleed 3 exploited'). And it does not sit within two words after a
negating or attributing word in its headline ('no evidence', 'denies', 'claims').
Otherwise the card is titled by its terms, as every card was before. The terms made
the title 'Google' on Nov 17, when GTIG's AI threat report and BleepingComputer's
piece on it shared only the reporter's name; the title is now the report's or its
subject's ('fully-automated AI attacks' or 'GTIG AI Threat Tracker' in the dry runs).
A title that fails when the model proposes it is logged, and never costs a group its
card. The card's ID still comes from its terms, so a retitle moves no anchor. An
afternoon update keeps a kept card's saved title, and so does a replay that makes no
call; a replay that calls (its unlinked items changed, or the day's call failed) takes
the model's new titles. Either way a saved title is checked again against that day's
headlines and today's rules, so one whose headline a rule took away, or one saved
before these checks, falls back to the terms, without a log line. The marker's reason
for lifting an item on such a card from Read only to Watch names the terms, the
grouping's basis, not the title. An AI card's lane comes from its items' own wording,
and it sits after the stories in that lane. It never joins a story with a key, is not
saved as a story, and gets its own cited summary like any card, so it can reach the
week brief. On the weekly page a row an AI grouped carries a 'Grouped by AI' chip (its
terms on hover), and a row whose card had two titles over the week, or whose title
another row shares, is titled by its terms, because the week in brief links its
sentences to rows by title. Dropped proposals are saved in the issue with the reason
(`ai_groups.dropped_detail`). With no key, or with `--no-summary`, there is no call and
no group; a failed call leaves every item a row.

The model decides what to propose; code only checks that the stated terms are really
in each item. So a wrong group is possible, and the terms on the card are how a thin
basis shows. Tried on the eight items the 2026-10-31 issue left unlinked, it made the
four Claude Code rows one card and grouped the two WordPress rows on 'WordPress' alone.
That looks right for the pair (both report attempts to exploit a new high-severity
remote code execution flaw in WordPress that week), but it rests on a vendor name the
rules would never group on by itself. A run over the 24 unlinked items of the
2026-10-30 backfill still in the feeds made no group, and kept apart four GitHub items
on different events (Gheist, GhostAction, the npm firewall and a repo worm). One call
costs about 800 to 2,000 input and under 100 output tokens.

**Posts in AI groups, a trial since 2026-11-17.** Until then the call saw news items
only. The analyst asked to "test and observe" letting posts in, after Catalin Cimpanu's
post on Anthropic shortening its disclosure deadline sat in the Social posts panel beside
the Project Zero card. The social posts no story claims (up to 12, oldest first, after
the news items) are now offered too, with the same rules and term check. A group must
hold a news item (never posts only), and X posts are never offered, since their text
comes from a Nitter instance the project does not run. A post that lacks a term, or that
an earlier group took, leaves the group alone: the articles stay grouped, so a post never
costs a group its card. A day with one unlinked article and at least one such post now
gets a call too (before the trial a call needed two unlinked items). A matched post is shown and
nothing else. When its group has two or more news items, it sits on the card with the
note "Matched by AI on shared terms: ...". When its group has one news item, there is no
card: the article stays a single row, and the post sits in the Social posts panel naming
its headline in quotes ("On 'Hackers plant GSocket ...'"), so it does not read as a story
name, with the same note. A UI review of the trial pages (2026-11-17) also asked that a
linked 'On' label be underlined, so linked and unlinked labels differ by shape as well as
color; that holds for every post. A matched post never counts as an item or a source and
never moves the card's lane. The second read runs before grouping and never reads it, so
it stays out of the posts the lane reads. It is never offered to the AI summary, never
read by the priority marker, and not counted or ordered on the weekly page. The run saves
what it offered (`ai_groups.offered`), each card's matched posts (`posts`) and the
one-article pairs (`pairs`), and the day's count (`counts.social.ai_matched`), so the
trial can be counted from the saved issues. A replay sets the same matches again. A
day grouped before the trial keeps its groups with no posts when its unlinked items are
unchanged or model calls are off; when they changed and model calls are on, it is
grouped afresh with posts offered, like a new day. A post an AI grouping matched does
not count toward whether a card's summary is redrafted on a replay. Measured before the
build, on Nov 2 to 17: a deterministic rule (a post holding every term of a same-day AI
card) joined 0 of 52 unclaimed panel posts. Calls with posts offered on Nov 6, 10, 12
and 17 put no post on a card with two or more articles. They paired two posts with a
single article, both correctly: Microsoft Threat Intelligence's GSocket post with
BleepingComputer's piece (Nov 12), and Dark Web Informer's Optimizely post with The
Hacker News's piece (Nov 17). Under the same-incident rule the Anthropic post joined
nothing. A replay of Nov 12 to 17 with the build, on a copy, matched those two again
and two Catalin Cimpanu posts on Nov 16 (Telegram widgets, Copeland XWEB EVO), each
to the one SecurityWeek piece on the same attacks; all four read as correct. Nov 16 was
grouped afresh because today's rules no longer leave one of its items (a Cybersecurity
Dive piece) unlinked, so its unlinked set had changed. A
second replay of that copy with model calls off gave the same six issues. Review
around 2026-12-01.

**Short product names.** A KEV product name under five characters with no space
counts only in the headline. 'PHP' in a summary pulled a Risky Business News item on
Belarusian state hackers and a Talos newsletter into PHP2Shell; 'Brotli' and 'Linux
Kernel' in a summary are the flaw.

**Not keys.** Microsoft KB numbers name an update package, not a flaw, so they are not
advisory IDs: the Windows 11 preview update KB5127936 had become a story of its own.

**Several CVEs, no name.** Each CVE opens its own story, titled by the CVE, so an
analysis naming three Langflow flaws is not titled Langflow. The daily and weekly pages
print such an article once per lane, listing every ID (see Cards under "The issue
page"). A roundup is the
exception: since 2026-11-02 it keeps no IDs (see Keeping roundups, guides and roll-ups
out), and a Metasploit Wrap Up, which named seven CVEs on Oct 23, is one row under
Research. The wrap-up joins no card, but every saved story holding one of its CVEs
records its link: the KEV panel then counts the module as coverage on each day of its
window, and the research desk lists it as new since a capture.

**Order and state.** Items are processed in date order, so feed order never changes
the result (checked by shuffling a live week five times). Stories persist in
`state/stories.json` beside `seen.json`, with each item's URL and day, so tomorrow's
PHP2Shell coverage joins today's story and is marked UPDATED, and a rerun counts no
item twice. A story with no new coverage for 30 days expires.

The names a story takes outlive it (the names build, P3, since 2026-11-30):
`state/names.json`, written in the same commit as `stories.json`, keeps every name a
story learned or opened with (not the names the list bound) and never drops one. Each
entry holds the name's kind (a listed name's own; a coined shape is a flaw, a quoted
phrase an attack), its IDs, fixed when the name is first recorded (the IDs its story
held when it took the name, so PHP2Shell keeps CVE-2026-109618 and CVE-2026-109619 and
not the PHP CVE it later gained through the name; a listed flaw holds the IDs its
entry lists; an attack name holds none), its story, the outlet, date, link (web
addresses only) and headline that taught it ('named it beside CVE-2026-...' or
'opened the story'), how the rules caught it, and the days it was first and last seen,
with the time when the 5 PM update fetched it when every item naming it came in then.
One item teaches at most three new names a run, and one outlet ten, since entries never expire. A broken
`names.json` stops the morning run before the fetch; it is never rebuilt over.
Each issue saves the register its run started from in its inputs, so the update and a
replay start from the same one; an issue saved before the register rebuilds it from its
saved stories. KEV records for IDs only the register holds are saved apart, as
`names_catalog` in the inputs, so the rules never read them; an update item that names
one of those IDs brings its record back.

Linking reads the register (the names build P4, since 2026-12-01). A learned name is
known on first sight after its story has expired, so an item naming it is kept and
keyed. Each entry also records every outlet that named it, and a learned flaw name with
IDs binds to the story holding those IDs, as a listed flaw name does, only once two
different outlets have named it: one outlet's name is recorded but never titles or keys
a story by itself. An outlet counts only when its item carries one of the name's IDs,
and, for a quoted phrase of plain words ("Patch Tuesday", no digit or inner capital),
only when its headline quotes it. A story holding such a name learns no
other flaw's ID, from the name or from a product join; an item naming it only beside
other names opens stories for those names too, and learned names printed beside other
flaws' IDs open no story of their own, as listed names do. A quoted name
learned beside a CVE is a flaw with that CVE; one learned with no ID is a flaw or an
attack by its headlines' words, an attack word winning, and it keeps the vendors its
story named. Once its story has gone, a quoted name keys only a headline that prints it
as written and carries one of its IDs, or, with no ID, names a vendor it stored. When
the names list and the register give one name different IDs (the register's from two
outlets or more), the card says so in a Name conflict line and neither set binds.
Names an item printed while it sat on two stories, held by neither, are kept as
sightings (three an item, ten new names an outlet and thirty a run); they bind to
nothing. A coined name in a headline that joined a listed flaw's story only by product
opens its own story (USB2Shell no longer joins the Fragnesia card).

Only stories with CVE IDs go to the triage list for `cve-batch-triage`, which takes
IDs. Stories without one show 'No CVE id in coverage' on a card or 'No CVE id in this
item' on a row, and are listed by `--watchlist`, to re-check once an ID is assigned.

Supply chain incidents mostly live outside CVE space, so the advisory IDs carry the
OSV-family namespaces. On an older supply-chain tracker of 34 entries, 21 had no
identifier at all, and PYSEC, GHSA and RHSB carried most of the ones that did.

## The issue page

Each run writes an HTML issue, `digests/YYYY-MM-DD.html`, opened locally in a browser.
It is self-contained: one stylesheet, one short script (below), light and dark themes,
fonts from Google Fonts with system fallbacks. The masthead can show Bugatu, the
digest's character, beside the title: `assets/bugatu.webp`, a 224px copy of the
generated art shown at 112px, inlined as a data URI so each page stays one file. Since
2026-11-02 it is switched off (`SHOW_MASCOT = False` in `issue.py`) and the masthead
shows the title alone; set it to True and run `--rerender` to bring it back. A
checkout without the file renders the masthead without it. Beside the issue go its Left out page
(`YYYY-MM-DD-left-out.html`), the week's page (`week-YYYY-MM-DD.html`, named for its
Sunday, and `weekly.html`, a copy of the newest week's) and `index.html`, the list of
issues. Under the Daily and Weekly tabs on the daily and weekly pages sit the week's
seven date boxes, Sunday first (added 2026-11-02): a day with an issue opens it, the
page's own day is filled in, a day with no issue is dashed, a day still to come
dotted, and arrows either side open the previous and next week's page when it has an
issue. Each run rewrites every daily page of its week, so earlier days' boxes link the
days added since, and of the week before, so their next-week arrow opens the new week
once it has an issue (since 2026-12-01; before, a past week's daily kept a dead arrow).
On an issue older than the newest report listed, the Recent reports intro adds
'Listed as of' that report's date, after this issue. The Markdown digest
was retired with this page (decided 2026-10-28); `2026-09-21.md` stays as history.

The page is rendered by `scripts/issue.py` from the issue's data, which `digest.py`
saves first as `state/issues/YYYY-MM-DD.json`. The weekly issue is built from those
files. After a change of look, `--rerender` rewrites every saved issue's pages, then
the week pages, `weekly.html` and `index.html` as of the newest: no feed is fetched, the saved AI
summaries are reused, and no state changes. After a change of rules, `--replay` remakes
the issues themselves (see "Replay" under "Running it"). Every string from a feed is
escaped and a link is kept only when it is http or https, because feed text is
untrusted and these pages may be published.

**Lanes.** Each story sits in one lane, the first of these that any of its items or
the posts beside it supports:

| Lane | Supported by |
|---|---|
| Reported exploitation, Supply chain group | an outlet, vendor, agency or social post reporting a supply chain attack, today or on an earlier day: a supply chain signal ('supply chain attack', 'trojanized', 'malicious package'), or a place ('GitHub repos', 'npm package') beside an attack word ('worm', 'stolen') in an item that names no flaw |
| Reported exploitation | an outlet, vendor, agency or social post saying 'exploited', 'exploitation', 'in the wild' (beside an attack, exploit or flaw word), 'attackers exploit' and the like, today or on an earlier day |
| Attackers probing | 'scanning', 'probing', 'exploitation attempts', 'attempting to exploit' and the other attempt verbs, 'honeypot', 'sensor network', 'our sensors' (since 2026-11-09: SSHole's 'Gain Root on Honeypot' headline sat in New flaws on Nov 7), a sensor network's exploitation wording (see Social posts), and an item the second read moved here on a honeypot or probing quote (since 2026-11-18, see "The second read") |
| Research and exploit development | the scope gate's research signals (since 2026-11-17 these include disclosure-policy phrases: 'disclosure deadline', 'disclosure policy', 'disclosure window', 'disclosure timeline'), 'proof of concept', 'researcher reveals', 'Metasploit', 'exploit module', and exploit words in an item that names a benchmark or a Metasploit module |
| New flaws | everything else on the page |

Supply chain is a group inside Reported exploitation, shown under its own heading at
the end of that lane on the daily page (decided by the analyst 2026-11-01). On the
weekly page its stories sit in among the lane's cards and single items, each marked
with a Supply chain chip beside the KEV chip (at the analyst's suggestion the same
day: in a grid of cards a heading split the lane in two). The chip is a solid purple
fill with bold text, like the KEV chip, since a tinted tag was too faint to pick out
among the outlined ID chips. The lanes step down from
attacks reported to none, and a supply chain attack is a reported attack that rarely
exploits a flaw or gets a CVE. Until then it was a lane of its own after Attackers
probing, which caused two errors. A supply chain attack whose outlet wrote 'hackers
exploit' left it for the first lane, and Google Threat Intelligence's investigation of
the AOMEI update-server compromise sat under Attackers probing because its summary said
'scanning', so the outlet's verb decided. And every item with a supply chain word was
read as an attack: GitHub's 'npm Firewall to Block Malicious Packages' launch (Oct 29)
and Will Dormann's post on a GitHub repo of claimed PHP zero-days sat in the lane, and
the priority marker read the launch as an attack. Now a story that any item reports as
a supply chain attack goes in the group whatever else its items say, and is kept there
on later days by `supply_by` in `stories.json`, as `exploited_by` keeps Reported
exploitation, and its card still names outlets that reported plain exploitation
earlier. A place word needs an attack word in the same sentence, and a headline that
names no flaw (`scope.supply_chain_flaw_words`, which leaves out attack verbs such as
'exploited'), so a GitHub Actions flaw that 'lets attackers steal tokens' is a flaw,
not an attack, while 'Hackers exploited npm package to steal tokens' is one. The flaw
check reads only the headline because summaries name the CVE a compromised package got,
or the payload's 'remote code execution'. A place and an attack word never move a story
that holds a CVE or advisory ID: a post beside PHP2Shell saying its 'exploit dropped on
a GitHub repo, attackers stealing creds' would otherwise have filed that flaw's
exploitation under Supply chain; a supply chain phrase still does. Before the supply
chain words, four kinds of
phrase are blanked (`lanes.supply_negation_patterns`): a modal with a consequence verb
('could enable supply chain attacks'), a consequence with none ('exposes developers
to', 'lets attackers launch'), defense verbs before an attack phrase or a place ('Block
Malicious Packages', 'Hardening GitHub Actions'), and checking or scanning a place. A
modal alone, 'may', and defense nouns blank nothing, because 'a worm that can publish
malicious versions of itself', 'In May, a supply chain attack' and 'Defense contractors
hit by supply chain attack' report attacks; 'detects', 'flags' and 'catches' are left
out too, because a vendor that flags malicious packages is reporting packages attackers
published. A code review of the first version found those over-blanking cases and the
verb gaps the same day. Known gap: a breach whose data was posted to a GitHub repo reads
as a supply chain attack; the AI second read, which now covers the group, is what
catches it. On the week's 584 feed items the change moved four: the AOMEI investigation
into the group, a Google pipeline-hardening guide that describes recent campaigns from
the first lane into the group, the npm firewall launch to Left out, and the Dormann post
to New flaws. No story changed lanes.

The words live in `keys.json` under `lanes`, reusing the `scope` lists rather than
copying them. Negations and conditionals are blanked first, within one sentence, so
'no evidence the flaw has been exploited' and Adobe's 'if successfully exploited, could
result in' support nothing, while Apple's 'may have been exploited' still counts as a
report of attacks. A negation takes an 'in the wild' right after the exploit word with
it (since 2026-11-01): before that, Rapid7's 'GitLab's release notes do not report
exploitation in the wild' left 'in the wild' standing and read as a report of attacks.
A plain negation reaches 6 words ahead; an absence of evidence ('no evidence', 'no
indication', 'no reports', 'not aware of') reaches 12, to the last exploit word in reach
(since 2026-11-11): before that, Rapid7's Able2Shell post (Nov 10), where N-able 'had no
evidence that any customer environment had been successfully exploited', filed the
story under Reported exploitation. No negation reaches past 'but', 'however',
'although', 'though' or 'while', so 'no evidence of data theft, but attackers exploited
it' still reports attacks. Probing phrases are blanked before the
exploited check, so 'PHP2Shell exploitation attempts continue' reads as probing.
'in the wild' supports nothing unless the item also names an attack, an exploit or a
flaw: Talos's NIK C2 post (Oct 30) saw a command-and-control framework 'in the wild'
and named no flaw. An item that names a benchmark reads its exploit words as what was
measured, so they support Research: The Hacker News's 'Gemini 4 Carbon Leads Benchmarks
for Finding, Exploiting, and Patching Vulnerabilities' sat under the first lane on Oct
30. An item that names a Metasploit module reads the same way (since 2026-11-02, the
analyst: Metasploit module content is exploit development): a module write-up says
'This module exploits' about the module. Rapid7's BeyondTrust analysis ('A Metasploit
module now implements the chain') moved from New flaws to Research with it. The bare
word Metasploit only adds Research support, which never outranks a report of attacks,
so an attack report that names Metasploit as the attackers' tool stays in the first
lane. The price: an item that reports attacks and also names a module reads as
Research, unless another item in its story reports the attacks. The analyst flagged both, with two items the dropped 'hijack' signal had let in, on
2026-11-01. The noun 'exploitation' naming the activity in general rather than an attack
on a flaw is blanked too, and the phrase supports Research, quoted on the card (since
2026-11-19, `lanes.abstract_patterns`): 'vulnerability discovery and exploitation' (or
research) and 'exploitation pipelines', each only where its clause ends right after it
(a comma, a period, a colon, the end of the headline). The Nov 17 GTIG AI Threat Tracker
and BleepingComputer's article on it sat under the first lane on those words alone,
though neither named a flaw or a target. Anything else after the phrase keeps it a report
of attacks ('exploitation pipelines targeting Ivanti EPMM', 'exploitation attempts'); the
one continuation allowed is GTIG's own 'against internet-facing servers'. The patterns
stay narrow on purpose, because wider forms ('reconnaissance and exploitation', 'from
discovery to exploitation', 'exploitation frameworks against Fortinet devices', 'better at
exploitation, breaching 30 Cisco devices') describe real attacks. The price: a comma
counts as a clause end, so 'exploitation pipelines, hitting 400 Ivanti gateways' reads as
abstract unless another word in the item reports the attack; no saved item is written
that way. No CVE ID is required for a report of attacks, since that would drop no-CVE
attacks such as the Optimizely supply chain incident. Over the 1,284 saved items of Nov 2
to 19 the rule moves three (the two trend pieces and Project Zero's policy piece) and no
real report. It does not cover a skill claim ('beats GPT-5.6 Cyber at exploitation') or a
statistic ('exploitation now starts before a patch exists'). Advisory boilerplate with
the modal after the word is blanked as a negation (since 2026-11-23):
'exploitation' or 'successful(ly) exploit...', then a modal (could, would, may, might,
can) up to 5 words later, then a consequence verb ('allow', 'lead', 'permit', 'gain',
'not' and others), as in SecurityWeek's 'Successful exploitation could lead to
unexpected behavior' and Microsoft's 'An attacker who successfully exploited this
vulnerability could gain'. Over the 1,634 saved items of Oct 30 to Nov 23 it moves four
and no real report: The Hacker News's CryptoPayment Gateway piece (Nov 3) goes to
Attackers probing on its honeypot sightings, and SecurityWeek's Citrix (Nov 13) and PHP
(Nov 20) patch pieces and Cybersecurity Dive's Java piece ('exploitation would not be
easy', Nov 19) lose their only attack word. The verb is required, so 'exploitation may
have started', 'could spread' and 'may be linked to' an actor still report attacks, and
so does 'exploitation around May allowed', since the verb must be the base form. The
words between the two stop at a comma, at a relative clause ('active exploitation of a
Citrix flaw that could allow takeover', the usual headline for a flaw under attack), at
'in the wild', 'attempts' and 'pipelines' (so 'exploitation attempts that could lead'
stays probing), at 'attacks', 'against' and 'targeting', and at words that report a
real find ('has', 'was', 'began', 'observed', 'ongoing'). A fact word before the noun
('active', 'ongoing', 'mass', 'zero-day', 'widespread', 'confirmed', 'in-the-wild')
keeps it a report, 'could be used to' does not count as a consequence ('exploitation of
the zero-day could be used to deploy webshells'), 'not have' is left alone
('would not have succeeded'), and 'may' after a date word ('in', 'since', 'of', 'last')
is the month. The price, found in the code review and pinned by a check: an incident
write-up's 'once inside, exploitation would allow the gang to deploy ransomware' or
'exploitation by Chinese hackers can give them access' reads as boilerplate, because
Cisco's and Microsoft's own wording is 'exploitation by an unauthenticated attacker
could'; another item in the story usually carries the attack. Saved stories keep the lane they were given; the change
reads from the next run. Microsoft's Nov 6 'conditions for exploitation' post has no
modal and still reads as a report of attacks. A
loosely matched item counts only in a story where every item is loose: a loose Cisco
headline about another flaw must not move a keyed story. Every card says why it is in
its lane in plain words, naming the outlets ('Reported as exploited by The Register and
SecurityWeek'), and a correction or retraction in any item is surfaced. Each headline,
row and post that put its story in the lane quotes the words that did, as printed and
where (since 2026-11-01): "Read as a report of attacks: 'Exploiting' in the headline"
would have shown the Gemini benchmark mistake on the page itself. A single-item row has
no reason line, so when a post or an earlier day put it in its lane, that reason is
its note. A question, one sentence ending in '?', reports nothing ('Is X being
exploited?'), and never reaches back from the summary into the headline. Its pattern
starts only at the start of a sentence (since 2026-11-23): the same
matches, but before that it retried from every character, so the time grew with the
square of the headline's length (1.7 seconds at 40,000 characters, about 7 at 80,000).
Lane mistakes
stay visible because every headline is listed.

A CISA KEV listing supports no lane (decided by the analyst 2026-11-01; until then it
put a story under Exploited in the wild, the lane's old name). CISA counts attempted
exploitation as exploitation, code run on a honeypot included
([CISA's criteria](https://www.cisa.gov/known-exploited-vulnerabilities-catalog/reducing-significant-risk-known-exploited-vulnerabilities)),
so a listing does not show that anyone was attacked. It shows as the 'KEV' chip
instead, and the lane comes from what outlets, vendors and agencies report. Outlet
write-ups that relay a listing ('CISA warns of actively exploited ...') still count,
because they report attacks in their own words. A KEV-listed flaw whose coverage reports
none sits under New flaws with its chip: the two disagree on the page, and the analyst
reads that as a reason to look closer rather than a fault to hide. On 2026-10-31 the
Rapid7 analysis of BeyondTrust Remote Support (CVE-2026-102764, listed Oct 16) was that
case.

A story keeps under Reported exploitation once an outlet or a post has reported
attacks on it. Each saved story records which sources reported it exploited and the day each first did
(`exploited_by` in `stories.json`), and on a later day whose items do not repeat it the
card says 'Reported as exploited earlier by The Record (Oct 30) and ...'. The KEV
listing did that job until 2026-11-01: on Oct 31 PHP2Shell's only new item was a
write-up with no attack wording.

**Cards.** A story with two or more items is a card: title, New story (a pale yellow
tag of its own since 2026-11-02, never a lane color) or Updated, a
KEV chip with its added date, CVE and advisory IDs, item and source counts with the
date span, other names, the AI summary when a key is set, the lane reasons, where each
learned name came from, and every
outlet's own headline with a grey note for product matches, loose matches and items
shared with another story. The first five headlines show; the rest fold into a list.
Below them, the story's social posts as rows, three shown and the rest folded, and the
count line says how many there are.
A story with one item is a row under Single items, and so is an in-scope item no
story claimed, marked 'No CVE id in this item, not linked to a story'. Patch roll-ups
are listed under New flaws instead of on the Left out page, and a Metasploit Wrap Up is
one row under Research and exploit development with its CVE IDs (its own Single items
row on the weekly page too), never a story per ID. An article naming several CVEs and
no name still opens a one-item story per ID (stories never merge), and an article that
several saved stories claim sits in each of them, but since 2026-11-19 the page prints
such an article as one row per lane: Rapid7's ONLYOFFICE post had
taken five identical rows in one lane on Nov 17, and The Hacker News's CISA write-up
on OpenSSH, GPUStack, FreeSWITCH and IBM three on Nov 11. The row lists every
ID in its meta line and says 'One row for N stories, one per CVE', or names the stories,
each with its IDs, when one is titled by a product rather than its ID ('GPUStack
(CVE-2026-102895)'). It makes one note of the IDs read from the summary, or says 'Each
CVE id read from the summary' when that is all of them, and drops the 'Also in' notes
that pointed at its own stories while keeping any that point outside the row. A note
from one story's own reasons, such as 'Reported as exploited earlier by ...' or 'First
posted on X by ...', opens with that story's name when not every story on the row has
it, so it is never read as true of every ID. 'KEV' and 'In coverage since' are said once
only when every story shares them; otherwise each story's own meta is a line of its own,
so a KEV listing is never read onto an ID that has none. The weekly page keeps its own
rule for its merged row and says KEV when any ID is listed (see Weekly below).
A CVE ID in a note or meta line never breaks across two lines. Each story ID stays a jump
target on the row, so the weekly squares and the panels still land there. The lane head
counts the stories and, when a row stands for several, the rows too ('6 stories in 2
rows', '3 items in 2 rows'), so it agrees with the row's note and the footer's totals; the
lane pill and the contents list count rows. The saved issue keeps a row per story; only
the page changes. Only rows with a link merge, and only rows from one source: a row with
no link is its own article, and another feed's copy of the same article keeps its own
row and source. The same article in two lanes, or in a lane and its Supply chain group,
keeps a row in each, since that is a lane decision, and an article two stories with
several items each share still shows on both cards with its 'Also in' note. The labels
say only what
the page holds (changed 2026-10-31): 'No CVE yet' read as a claim that no CVE exists,
and 'One-source stories' headed rows from several outlets on one incident, such as the
four on the trojanized Claude Code extension. The AI grouping, added that day, puts
rows like those four on one card (see "AI groups").

**In this issue.** A column left of the stories lists each lane with its count. It
stays pinned as the page scrolls, with the lane in view highlighted, so a reader twenty
cards into Reported exploitation still sees where they are. Under it, the sort order:
newest activity first. Under 1280px the panels below move under the stories to make
room. At 1024px and under the list goes, and a row of lane pills pinned under the
header takes its place and the highlight; above that width the pills are hidden,
since the list does their job (decided 2026-10-30). The highlight and the cut of long
posts are the page's one script, a fixed string that reads no feed text; without it
the list still links each lane.

**Panels.** In the right column: CISA KEV entries added in the window, each marked 'in a story' (linked to
its card), 'in a Metasploit roll-up', 'in a patch roll-up' or 'no coverage'; covered means a story holding the CVE has an item from
anywhere but CISA, today or on an earlier day, a Metasploit Wrap Up naming it included
(the saved story records the wrap-up's link). A new KEV entry with no coverage is
listed only there, and so is one a wrap-up covers, whose CVE is on the wrap-up's
Research row; an entry only a wrap-up covers reads 'in a Metasploit roll-up', since
there is no card to link (the saved story also keeps the wrap-up's link under
'modules', since 2026-11-17). Then social posts not on a card, the CVE IDs in the issue to copy
into `cve-batch-triage` (the page says only 'for triage'; reader pages name no tool or
file), those of the stories and of the wrap-ups, and each feed's state. Under the story
IDs, in a block of their own so copying one never takes the other, go the IDs that only
the page's posts carry, in the Social posts panel or on a card (`triage_posts`, since
2026-11-18, the analyst's pick): on Nov 18 Electrum's exploited CVE-2026-117601 reached
the issue only through a Dark Web Informer post. An X post read through a Nitter
instance adds none, since the instance could make the words up. The block also lists
an ID a post names in passing, such as the CVEs a fake proof-of-concept campaign
impersonated. The block says 'Named only in social posts' and no more, since
no post is tagged unverified (2026-11-02). A post still opens no story and counts as no
coverage; `--triage-list` prints the story IDs only. The footer
counts every new item once: in stories, KEV entries with no coverage, KEV entries
covered by an exploit module roll-up, not linked to a story, patch roll-ups, exploit
module roll-ups, and left
out, with a link to the Left out page. Posts are counted apart: on cards, in the panel,
left out.

**The edition times and the afternoon marks** (since 2026-11-23). Under the date on the
daily and Left out pages a line gives the edition times in Eastern time: 'First edition
9:00 AM ET.', and on a day an afternoon update changed, 'Updated 5:02 PM ET: 7 items
added, 2 new stories, 3 cards gained items, 1 moved.', one sentence per update; the
cards are those whose head shows that update's '+N added' mark, counted from the page
(the saved `cards_changed`, cards whose summary offer changed, stays in the run log),
and 'moved' counts the Moved marks the update set. The footer
gives the same times ('First edition 9:00 AM ET. Updated 5:02 PM ET.') where it gave
'Generated ... UTC'. Every time comes from the issue's saved stamps, never the clock:
`editions`, else the run's saved `inputs.now`, else `generated` for an issue from before
2026-11-02, so a `--rerender` or a replay draws the same words. What an update fetched
says 'Added 5:02 PM ET': headlines, rows, social posts, KEV panel entries and Left out
rows, the in-scope list included. An Investigate today row that joined the panel at an
update says 'In this panel since 5:02 PM ET' instead, since a row can join the panel
without being new. A story first seen in an update says 'New story' with its
Added mark, on its card head or row; a card that gained headlines or posts says '+2
added 5:02 PM ET' on its head, once per update time. What an update moved says 'Moved
from New flaws at 5:02 PM ET' (the old lane for a story; for an item, what it left: 'the
SonicWall SonicOS card', 'Single items', 'Social posts' and so on), and an item that only
gained a place says 'Also placed here at 5:02 PM ET'. A merged row (one article whose
stories share a lane, see Stories) shows its Added mark once, and names the story a
Moved mark or New story belongs to when not every story has it ('CVE-2026-2: Moved from
the Delta crew card at 5:02 PM ET'). The marks are outlined labels in the text color,
Moved with a dashed border, never a lane color or a fill, so they read by their words
and border. The weekly page shows none. Without the `tzdata` package the times print in
UTC ('22:02 UTC') rather than fail the page.

**Weekly.** Weeks run Sunday to Saturday (since 2026-11-02; until then the page
rolled over the seven days ending on each issue). Every run rewrites its week's page
from that week's saved issues, and last week's, whose next-week arrow appears with the
new week's first issue; the daily page's Weekly tab opens its own week. One card per
story, three across (two, then one, on narrower screens; a stack of full-width rows
until 2026-11-01 made Reported exploitation the longest stretch of the page). A lane
with one or two cards shares the row between them, and a lane's only card lays its day
squares beside the text, as the rows did (2026-11-02: a lone third-width card left the
rest of the row empty). Each card has a yellow New tag in its top corner when the story's first issue is this week's (a story already
in an earlier week's issue gets none, so in the first week of the run every story is
New), the same KEV and ID chips as its daily card, the latest headline under a line
naming its outlet and date, and at its foot a Sunday-to-Saturday strip of the items
new in each day's issue and the totals, with social posts counted apart. A lit square
shows its count and opens the story in that day's issue (it replaced an 'Open in the
Nov 2 issue' link on 2026-11-02, which crowded the headline). A day with no issue is a
dashed square, not a zero, and a day still to come is dotted. A square with no items
holds a faint weekday letter (S, M, T and so on), so a reader can tell the squares are
days, and hovering any square names the date. Stories with
one item that week are rows under Single items, which carry KEV as text in their
meta line, as single items do on the daily page. An article naming several CVEs opens
a one-item story per ID, and since 2026-11-18 the weekly page shows it as one row
listing every ID (KEV when any is listed): Rapid7's ONLYOFFICE post (Nov 16, five CVEs)
filled Research and exploit development with five identical rows, since the weekly row
shows none of the daily row's 'Also in' notes. The merge spans a lane and its Supply
chain group. A single item's row keeps the second read's note, and no other. Supply chain has no heading here:
its stories sort in among Reported exploitation's, card or row, with a Supply chain
chip. In each lane the story cards run most sources first, then most social posts
(a relay feed's posts not counted, since 2026-11-12), then newest issue, then title (the analyst, 2026-11-02; newest first until then), and
the contents list says that is coverage, not a priority. Single items run newest issue
first, then by title. The same pinned In this issue list sits on the left. The week in
brief heads the stories; it took in So hot right now's list of the busiest stories on
2026-11-02, since both named the same stories: each bullet leads with its story's
title, linked to the story's card on the page, and its source count, and with no brief
saved the busiest list stands in. Beside the stories go the KEV entries CISA added
that week, each listed once (each daily panel looks back several days, so entries from
before Sunday are left off).

## The priority marker, in shadow mode

Built 2026-10-31 from the priority plan, and not shown on any public page until 2026-11-17; since 2026-11-04 the private desk lists it for testing (its priority test section). Since 2026-11-17, after the second shadow review, the daily page opens its side column with an **Investigate today** panel: version 1's Investigate today stories and unlinked items, each with its reasons, under a line that says what reaches it (attacks or scanning reported, something new since the story was last in an issue, and CISA asking agencies to check for compromise or a match to the team profile, named). It says "Nothing today" on a day with none, and on a day the marker failed it says the check failed, under a dashed border so it does not read as a quiet day. Reasons that differ only in their CVE ID print once with every ID; a KEV listing with no card reads "no coverage", as in the KEV panel. The contents list and the lane pills link to the panel first, since below 1280 px the side column falls under the lanes. Watch for change, Read only and version 2 stay off the page. Only an issue whose saved marker has `shown` gets the panel, so a past page re-rendered by a later run keeps its published look. Since 2026-11-23 an afternoon update reads the marker again over the whole day: a row that reads Investigate today only since the update says "In this panel since 5:02 PM ET"; a row last shown that no longer reads it stays in the panel, below the rest under "No longer at Investigate today after the 5:02 PM ET update:" (and, with no row left at Investigate, "Nothing is at Investigate today after the 5:02 PM ET update." above them), saying what it reads now and why ("Reads Watch for change after the 5:02 PM ET update", with its reasons, or "Not read on its own after the 5:02 PM ET update" for a story whose items joined another); and when the check fails at the update, the panel keeps the rows last shown under its dashed border and says so ("The 5:02 PM ET check failed; these are the rows from 9:00 AM ET."). Every run reads
each story and each unlinked item and gives it one of three outcomes, each defined by
what the analyst does: **Investigate today** (go to the primary records, collect
indicators, look for it in the estate, pass leads on), **Watch for change** (nothing
yet), **Read only**. The outcome, the key that drove it and its reasons in plain words
are saved in the issue data under `priority`, and each story's readings are saved in
`stories.json`. Nothing reaches the page until the analyst has reviewed, over the
daily run, how often each outcome fires; until then no page shows a priority.
`--priority` lists the newest saved issue's Investigate and Watch entries with their
reasons, `--priority 2026-11-01` a given day's.

It is rules, not a score and not a model. Source count is never an input. It reads,
per CVE or advisory ID:

- **Exploitation**, on the shared ladder and provisional: `Reported*` when the ID is in
  CISA's KEV catalog, or when an item that prints the ID itself reports exploitation or
  a supply chain attack (until 2026-11-01 every ID in a Supply chain story read
  `Reported*`); `Suspected*` when the only activity is
  scanning or attempts; otherwise `No Known*`. Never `Confirmed*`. Per ID, not per
  story: the Linux Kernel story held a KEV-listed CVE and a lab-only one that joined on
  the product name, and only the first reads as exploited. A story with no ID gets one
  reading, from its lane.
- **CISA's compromise check**: KEV's forensic triage flag, CISA asking agencies to check
  for compromise and not only to patch. Read from the whole catalog the run already
  downloads, so a CVE listed before the 7-day window still counts (BeyondTrust Remote
  Support, CVE-2026-102764, added Oct 16 and written up by Rapid7 on Oct 30).
- **A public exploit module**: a Rapid7 Metasploit Wrap Up that names the ID. The
  wrap-up opens no story since 2026-11-02, so the run hands its CVE IDs to the marker: a
  story with new items in the same run that holds one reads the module there, and the
  rest are read on the wrap-up's own row, one reading per CVE, matched against no
  profile because its headline names several products. A known gap: a CVE held only by
  a story saved on an earlier day, with nothing new today, is read on the row, so that
  story's saved readings never show the module, and a later run compares against
  readings without it. Left for the marker review in shadow mode.
- **The team profile**: `scripts/profile.json`, an example for a US enterprise, or
  another file with `--profile` (`scripts/profiles/` holds four more examples: a
  consumer app platform, a managed security provider, a hospital or health system, a
  federal civilian agency). Product, platform and actor names only, matched against the
  story's title, the headlines that sit in that story alone (not one the AI second read
  moved out of Reported exploitation), and its KEV vendor and product, never a summary. A match's reason reads "The story name, a headline or a KEV
  record names a team profile entry: Hypervisors, ESXi." It says where the name was
  found, not what the flaw is in: until 2026-11-17 it read "Matches the team profile:
  Hypervisors, ESXi." for PHP2Shell, because two headlines said attackers used it to
  wipe ESXi hosts, and that read as if the flaw were in ESXi. The matcher does not
  record which of the texts named the entry, so the line lists all three.
- **What changed** since the story was last read: a new story, a KEV listing, a higher
  exploitation reading, the first item reporting attacks on a flaw already in KEV, a
  Metasploit module, known ransomware use, the first agency or research-team item, a
  correction. More coverage is not a change. A story saved before the marker existed has
  nothing to compare against, so on its first reading only a KEV listing since the last
  issue or a correction counts.
- **A shared roundup is not the first research item** (the analyst, 2026-11-19): only
  an agency or research item that sits in this story alone counts as its first agency or
  research-team item. SANS ISC's Nov 18 diary 'Java4Shell, NGINX2Shell and more' sat in
  Java4Shell's story and in one it only mentioned in passing, and added 'First item from
  an agency or a research team.' to that second story's Investigate today row on Nov 19
  (its other change that day, a new CVE read as exploited, kept it there). A shared
  roundup neither counts as the first nor uses it up: the saved `agency_or_research` flag
  the next run compares against is set by an own item, cleared by a run that touched the
  story with no agency or research item, and kept as it was by a run whose only ones are
  shared roundups. So a story's first own item after a roundup still reads as first, and
  an own item after a roundup-only day that followed another own item does not. As
  before, first means since the last run that touched the story: a SANS ISC diary of
  Nov 12 on exploit attempts read as first after a Nov 11 run with no such item, though
  its story opened on Nov 10 with CISA's KEV entry. Any agency or research
  item, shared or not, still keeps an item with no ID worth watching, and still feeds
  version 2, unless the AI second read moved it out of Reported exploitation (see the
  second read).
- **An old flaw is not new** (the analyst, 2026-11-06): a new story is no change when
  every ID that reads as attacked or probed does so only from a KEV listing more than 90
  days old (`OLD_LISTING_DAYS`) and none of its items reports attacks. SANS ISC's Nov 5 diary on
  scans for Cisco IOS XE's CVE-2023-20198, listed Oct 16, 2023, was a new story and read
  Investigate in version 2; it reads Watch now, with a reason saying why. An item
  reporting attacks on the old flaw, a new campaign for instance, still makes the new
  story a change, and on a saved story the first such item is a change too (saved
  readings carry `reported` since then; one saved earlier counts nothing). A KEV
  listing from another year shows its year, on the chip and in the reasons: 'KEV, added
  Oct 16, 2023'. 90 days, not the 7-day window, so a fresh n-day stays new through its
  main exploitation wave: BeyondTrust Remote Support's CVE-2026-102764, listed Oct 16,
  2026 and written up by Rapid7 on Oct 30, still reads Investigate.

Investigate today needs exploitation (`Reported*` or `Suspected*`), reach (the
compromise check or a profile match) and a change. Exploitation without both of the
others is Watch, and so is a public exploit module with no attacks reported. So is a
flaw the team profile names with no attacks reported (the analyst, 2026-11-09, after
Langflow's critical flaws on Nov 2 and SonicWall's end-of-life GMS on Nov 5 sat at Read
only): its reasons open "Watched because a team profile entry is named; no attacks
reported yet.", and the first attack report or KEV listing is a change that takes it to
Investigate. An attacked key with neither kind of reach says "No team profile entry
matched, and CISA has not asked agencies to check for compromise." Until 2026-11-17 the
two lines read "In the team profile" and "Not in the team profile", which, like the old
match line, read as if they said what the flaw is in; they now say what the matcher
found. "No entry matched" also stays true where no match runs: a Metasploit wrap-up's
own row, and a run with no profile. An attacked key
drives a story's reasons ahead of a key watched for the profile alone. A story or
item with no ID needs an agency or research item, or a profile match, before it is
worth watching; an item the AI second read moved out of Reported exploitation gives
neither.

Two reason lines say exactly what the rule counts (shadow review, 2026-11-09). An
unchanged story reads "No new KEV listing, attack report, exploit module or kind of
source since the story was last in an issue." (it said "Nothing has changed", which
read false beside a card with a new item that day), and a news-only reading says "no
vendor or agency item reports the attacks yet" (or "the scanning"), since the old "no
vendor or agency source in the feeds yet" sat beside a SANS ISC item about scans. Unlinked items are read one by one before the AI grouping runs, so no
model shapes what the marker reads. A failure in the marker is recorded in the issue
and in `seen.json` and never stops the day's issue.

Gaps the reviews closed: a profile match lifting no flaw nobody reports attacking (the
Oct 31 TeamViewer flaw read Read only for a managed security provider) closed on
2026-11-09 with the Watch rule above. A new victim or target is still not a change
(PHP2Shell reaching Palo Alto firewalls); the 2026-11-09 review closed it without a new
rule, because the week's new-victim items had never joined their story at all, which
the vendor join now fixes (see Beside the vendor's attacked story); it reopens if a
linked story misses a new victim. The Supply chain lane counting every item as an
attack, so that GitHub's npm firewall launch fired for a profile listing npm, closed on
2026-11-01 when the group began to need attack wording (see Lanes).

### The scorecard: version 2 of the marker, in shadow mode beside version 1

Built 2026-11-03 on the analyst's criteria (design notes kept outside the repo), on its
own branch so it can be dropped whole. Version 1 stays
the outcome of record; version 2 is saved beside it under each story row's `v2`, and the
run's line and `--priority` show both and how many stories they differ on. It is a
readings table, not a total: each CVE gets rows with closed values, and the same three
outcomes come from version 1's tree with three changes.

It reads two keyless lookups, run before the issue is built (`scripts/lookups.py`) and
saved in the issue's inputs, so a replay reads the same facts. `--no-lookups` turns
them, and version 2, off.

- **The CVE record**, `cveawg.mitre.org/api/cve/<id>`, for every CVE the run reads:
  published, rejected (with the ID that replaces it) or disputed; the
  `unsupported-when-assigned` and `exclusively-hosted-service` tags; the CNA; the
  description's incomplete-fix or bypass wording and the CVE IDs it names; a reference
  tagged as an exploit; CISA's SSVC, shown and never read by the rules.
- **The WordPress.org plugin page**, when the record points at a plugin (its Trac or
  directory links, or the plugin directory as its collection): closed, with date and
  reason; last updated; 'Tested up to' against the current release; support threads
  resolved.

The rows (`scripts/scorecard.py`): **Validity**; **Support status**, 'No fix will come'
on one hard signal (the unsupported tag, or a closed plugin) and 'Likely abandoned' on
two or more soft ones (no update in two years, 'Tested up to' three or more majors
behind, a forum with many threads and almost none resolved), one soft signal shown as a
fact and never as abandoned; **Hosted service**; **Lineage**; **Old flaw, new record**
(the ID's year two or more years before publication); **EO 14028 critical software**,
from `scripts/critical_software.json`, an example map of product names to NIST's 11
categories, matched like the profile, the first matching category in file order winning
(Network control sits above the operating systems since 2026-11-06, because Apple's
'iOS' also matches 'Cisco IOS'; OpenSSH added under Remote access on 2026-11-09);
**Targeting history**, earlier KEV entries for the same vendor and product from the
whole catalog (about four in five 2026 KEV entries come from a vendor already listed,
so this row is a reason, never a gate); and the CNA and publication date, display only,
with the year when it is not the run's ('published Jul 12, 2000').

Targeting history matches names KEV files differently from the CVE records (since
2026-11-09, when the shadow review found 4 of 7 'none matched this product by name'
lines wrong). KEV's product matches when it equals the record's, is a whole-word part
of it, or all its words are the record's once the vendor's name and form words
('Appliance', 'Series', 'Switches', 'firmware' and the like) are set aside: Barracuda's
'Email Security Gateway (ESG) Appliance' and Zyxel's 'GS1900 Series Switches'. A
record whose product is its vendor's name covers that vendor's entries (Linux 'Linux'
and KEV's Linux 'Kernel'), and a record whose product KEV uses as a vendor counts that
vendor's entries (Google 'Android' and KEV's vendor 'Android'), only those naming the
product when some do (KEV's vendor 'PHP' also files PHPMailer). On the KEV catalog of
2026-11-09 this also counts Cisco's 'IOS Software' and 'IOS XE Software' entries for
an IOS XE Web UI flaw, and 'Drupal Core' beside the 'Core' entries for Drupal Commerce
Core, which the whole-word rule already counted. The history is computed in the live
run and saved in its inputs, so a replay keeps each issue's saved history.

What the rows change:

- EO-critical counts as reach for a CVE, like a profile match. A story with no ID
  still needs an agency or research item or a profile match (the analyst, 2026-11-09):
  Plex2Shell, a QNAP campaign with no ID and news coverage only, reached Investigate
  on Nov 7 on 'QNAP' alone. The EO map never watches an unattacked flaw; only the
  profile does.
- An attacked key whose product will get no fix counts as reach: the team, not a
  patch, is the defense. With no attacks reported it stays Read only.
- An incomplete fix or bypass of a CVE that is in KEV or read as attacked counts as
  reach; lineage alone is a reason only.
- A rejected ID leaves the tree, and the reasons name the ID to use.
- Targeting history changes no outcome.

The lookups are cached under `state/lookups/` for 7 days, at most 80 new calls a run,
and only URLs built from a checked CVE ID or plugin slug are fetched, never one found in
a record. A lookup failure costs its row; a scorecard failure is recorded under
`priority.scorecard.error` and leaves version 1 as it was. Unlinked items and wrap-up
rows have no record read, so their version 2 outcome is their version 1 outcome.
`--no-save` still fills the lookup cache, which is a cache, not state.

First shadow check, replaying the saved Nov 2 and Nov 3 issues with live lookups (US
enterprise example): Nov 2, no difference; Nov 3, two stories to Investigate today. One
is CryptoPayment Gateway (CVE-2026-81648), reported attacked, closed by WordPress.org on
Aug 28 for a security issue. The other is Synology DSM, a news-only exploitation
headline with no ID, lifted by the EO map's backup and storage category. For the review:
whether an EO match should satisfy the rule that a story with no ID needs an agency or
research item or a profile match (version 1 kept Synology DSM Read only on that rule),
and the targeting-history product match, which misses when KEV and the record name the
product differently (KEV's product name against a shorter one in the record).

## The AI summary

Optional, and the only text on the page the feeds did not write (decided 2026-10-28).
It condenses the feed text into cited sentences; it is not analysis.
`scripts/summary.py` asks Gemini Flash for two to four sentences per card, and for a
week in brief of three to five sentences at the top of `weekly.html`, at most one per
story and shown as a bulleted list, one cited sentence a bullet, each led by its story's
title in bold. It uses the
a Gemini API key, `GEMINI_API_KEY` (Claude Haiku 5.5 was the first choice; switched
2026-10-29 because a Gemini key with prepaid credit already existed). It
runs only when the key is set and the `google-genai` package is installed in the venv
(`python -m pip install google-genai`). Unlike `tzdata`, which every
run needs for Eastern time and which installs pinned from `scripts/requirements-lock.txt`
(see Running it), it is optional and not in that file. Without a key the package is
never imported, nothing leaves the machine, and the issue has no summaries. Single
items get none: their one headline already is the source. The AI grouping (see "AI
groups") uses the same key and models but writes no text of its own: a group's terms
are each found in every item, and its title is a run of words from one member's
headline, or its terms. A failed grouping call costs the run only its
groups, and the summaries are still tried.

- **Input** is only the card's items: outlet, date, headline and feed summary, one item
  per outlet first, up to ten. No web fetch, no outside knowledge. The feed text is
  sent as data, and the prompt says to ignore instructions inside it. Since a security
  review on 2026-11-12, each item sits between `<item n="...">` and `</item>`, with
  any item tag in its own text removed, so a post that writes '[3] BleepingComputer
  ...' cannot pass as another source; the grouping and second-read prompts do the same.
- **Social posts** on the card, the newest three, follow the news items, marked as
  posts. A relay feed's posts (Dark Web Informer) and X posts, read through mirrors
  that could make them up, are never offered (2026-11-12). The prompt says to cite one only for a fact no news item states and to name
  its author as the one saying it. A sentence citing a post shows its source as the
  post's own label, 'GreyNoise, Bluesky', so the reader sees it came from a post
  (', unverified' was appended from 2026-10-28 until 2026-11-02, when posts lost the
  tag).
- **One source per sentence.** The model returns each sentence with the number of the
  one item it rests on.
- **The check** (`summary.check`, no model): every CVE ID, number, capitalized name,
  weekday, month and date in a sentence must be in that item's headline, summary or
  outlet name. Case, a plural s, a possessive, digit grouping ('1,200') and spelled
  numbers up to twelve are allowed for, both ways: 'three' in the sentence passes on
  '3' in the item, and since 2026-11-17 '3' in the sentence passes on 'three' in the
  item, which matters because the prompt asks for digits (the only two drops from
  Oct 30 to Nov 17 were good sentences that did just that, SecurityWeek's 'within three
  days' and The Hacker News's 'three newest' releases); a date may also come from a weekday, 'today'
  or 'yesterday' in the item, resolved from its publish date. Numbers and names are
  looked for outside CVE IDs, so '2026' does not pass on a CVE ID alone.
- **Cut-off feed text** (since 2026-11-17, `summary.cut_tail` and `past_cut`): a
  sentence also fails when it repeats the last three words of an item's text that the
  feed cut off mid-sentence and then carries on with a word the item never has after
  them. The Hacker News feed stops near 390 characters, mid-sentence, on 35 of its 36
  items saved Oct 30 to Nov 17, and the model finished those sentences for it:
  'prompting Cursor to temporarily shut' came back as '... shut down the marketplace',
  and 'can use it to restore a' as 'restore a system state', where another item says a
  crafted backup archive. Replayed over the 175 sentences kept in that time, the rule
  drops five: those two, 'may also run' finished as 'run code', a Brotli CVE tied to its
  product past the cut, and 'GitLab Community Edition and Enterprise' finished as
  'Enterprise Edition'; it drops nothing else. The model still sees the whole text,
  because the cut sentence often carries the CVE IDs, CVSS scores and dates that good
  sentences rest on: cutting it from the prompt was tried first and hid them on 40 of
  135 items. Not cut: text that ends a sentence, text with no earlier sentence end (The
  Register's one-line standfirsts carry no full stop), a KEV entry (CISA's whole
  description, some ending without one) and a post. A period after an initial or a
  short form ('the U.S. Treasury', 'Oct. 28') is not taken for a sentence end. The
  digest's own cut at 1,500 characters, which ends in an ellipsis, counts as cut.
- **A sentence that fails**, or cites an item outside the story, is dropped, never reworded. The card
  says how many were dropped; each one is saved with its reason under
  `dropped_detail` in `state/issues/YYYY-MM-DD.json` (a scheduled run has no console)
  and printed when run by hand.
- **What the check cannot catch:** a claim built only from the item's own words that
  the item does not make, such as a reversed 'Cisco denied exploitation'. It stops
  invented names, figures, IDs and dates, not every misreading, so the headlines stay
  on the card to read against. Measured on 2026-11-17: Opus read all 175 sentences kept
  Oct 30 to Nov 17 against their items, and at least 9 said something their item does
  not. Four finished a cut-off feed sentence, which the cut-off rule above now drops.
  The other five rest on the item's own words: two change whether attacks happened
  (SecurityWeek's 'could allow attackers to ... gain root access' became 'have been
  exploited ... to gain root access'; a malware spread The Register's headline reports
  became something an MFA bypass 'may let' criminals do), and three state a link the
  item does not ('leading N-able to patch', firewalls compromised 'across two dozen
  targets'). A Gemini Flash reread, asking of each sentence whether its item says it
  and checking its quote in code, was tried on the same 175 the same day. At low
  thinking, the summary's own setting, it caught only the cut-off completions and
  missed both attack readings in two runs. At high thinking it caught the Barracuda
  one and the N-able links, but the call timed out or ran out of room on the largest
  card every time, which in a live run stops the summaries left, and it used about
  seven times the output tokens. So no model reread runs on summaries; the audit's data
  and the trial script are kept outside the repo, in the analyst's review folder.
- **The label** on every block: "AI-drafted. Each sentence names its source and was
  checked against that source's text." Each sentence ends with its outlet and date,
  linked to the item. Model output is escaped like feed text.
- **The week in brief** covers the five stories with the most sources that week, four
  items each, and uses the same check against each item's own feed text, which the
  daily issue saves with every card headline for this. The page says how the stories
  were picked: by coverage, not priority. Each kept sentence saves the title of the
  story it was drafted under (`story`), taken from the story block its cited item was
  offered in rather than looked up by link, because one item can sit in two stories;
  the bullet leads with that title in bold, the same title as the story's weekly card,
  linked to that card, with the story's source count. The brief is drafted each run over
  the calendar week to that day and shown on the week's page from its newest issue.
- **Models** are tried in order: `gemini-3.8-flash`, then
  `gemini-3.6-flash` and `gemini-3.5-flash-lite`. A model that is
  retired (404) or out of quota (429) hands over to the next for the rest of the run.
  The run prints which models answered.
- **Failures** never cost the issue. A refusal, a draft that ran out of room or
  malformed JSON costs that one card its summary and the run moves on. No connection,
  a rejected key, a used-up prepaid balance (402), a server error, or every model out
  of quota stops the summaries for the rest of the run, because the next card would
  fail the same way and a run of timeouts could pass the scheduled task's 15-minute
  limit. Calls happen after the same-day checks and the nothing-new check, so a run
  turned away, or a later run with nothing new, spends nothing. `--no-save` previews
  summarize too when a key is set. At an afternoon update a card offered exactly the
  items it was offered before keeps its summary word for word, and only new, changed
  and failed cards are drafted; when a redraft fails, the earlier summary stays with
  only the sentences whose cited item is still on the card, labeled 'Drafted 9:00 AM
  ET, before the 2 items added at 5:02 PM ET.' in the text color, and a summary the
  update drafted says 'Drafted 5:02 PM ET.' (see The afternoon update). The week in
  brief, on a page covering seven days, also names the day ('Drafted 5:02 PM ET on Nov
  18.').
- **Cost:** one call per card plus one for the week, on the key's prepaid balance,
  and one grouping call when two or more items are left unlinked
  (about 800 to 2,000 input tokens). Each run prints its call and token counts, and
  since 2026-11-17 the daily run and a replay also save them, because the scheduled
  task runs without a console and the printed counts were lost: one JSON line per run
  in `state/usage.jsonl`, with the time, the kind of run (`daily` or `replay`), for a
  daily run its `edition` (`first` since 2026-11-18, `update` since 2026-11-23: an
  update costs only its new, changed and retried cards, a regrouping when the offer
  changed and the second read of its new items), and each
  step (`grouping`, `second_read`, `summary`, `week_brief`) with its issue day and, per
  model, calls, input tokens with the cached part, and output tokens with the thinking
  part. Per model because the fallback chain can switch models within a run, and with
  the cached part because cached input costs a tenth as much. Tokens only, no dollars:
  a price table turns them into cost when shown. A step that fails after its call
  still records it, a run that made no call writes nothing, and a `--no-save` preview
  saves nothing, as it promises, so its calls go unrecorded. A failed write never fails
  the run; it is logged as `usage_error` on that run, or that replay, in `seen.json`. Gemini 3 models run
  with thinking set to low (`THINKING` in `summary.py`), because Google bills thinking
  as output and it was most of the cost. Measured on 11 cards plus the week in brief,
  2026-10-29 and 30: default thinking used 19,157 output tokens, about 8 cents a day
  on 3.8 Flash's 2026 rates; low used 2,365, about 1.5 cents, with as many sentences
  kept and none dropped. Google's rates double on 2027-01-01.
- **Size:** card headlines in `state/issues/` now carry their feed text (up to 1,500
  characters each), so those files are larger.

For the scheduled task to see the key, it has to be a user environment variable, not
one set in a single PowerShell window.

## The second read

Optional, since 2026-11-01. The lane rules read words, so a headline that says
'exploit' about a benchmark or a framework analysis can still land in Reported
exploitation: the Oct 30 issue had four such items, caught by the analyst by hand. The
second read asks Gemini Flash, once a run, whether each item that put a story or row in
that lane reports a real attack, and puts a note on the ones it doubts. It uses the
same key, models and failure rules as the AI summary. An afternoon update keeps every
verdict the day already has and reads only the items not read yet (see The afternoon
update); the Left out page then counts each run's reads apart, '12 items read at 9:00 AM
ET, 3 at 5:02 PM ET; 9 with the article's text, 2 doubts.' (`lane_check.by_run`).

Until 2026-11-17 it only flagged. Since then (the analyst, after the shadow review of
Nov 10 to 16) a 'no attack' verdict moves its item out of Reported exploitation, to the
lane its other words give (Research on research words, else New flaws), unless the
verdict's quote has a lane phrase for attacks or probing, a supply chain phrase,
'in the wild', 'in attacks', 'compromised' or 'canary' (bare 'attack' and 'exploit'
would hold three of the right moves below). Since 2026-11-18 a quote held only by
probing phrases, or one naming a trap (honeypot, honeynet, sensor network, 'our
sensors', 'our canaries', a canary network or hosts; `SENSOR_WORDS`), moves its item to
Attackers probing instead, with "; moved to Attackers probing" on its note and "Read as
probing: 'honeypot' in the article" as its lane reason ('in the post' for a post), so
long as the quote has no 'in the wild', 'in attacks', 'under attack', 'under active
attack', supply chain phrase or victim word (the telemetry rule's
`lanes.telemetry_victim_words`: compromised, victim, breached, stolen and the like).
Bare 'canary' names no trap, since 'Chrome Canary' and 'stack canary' are common in
exploit news (the code review, 2026-11-18); it still holds an item, as before. A honeypot hit is attackers trying, the analyst's reading of KEV
and sensor networks since 2026-11-01: BleepingComputer's piece on cloud keys leaked in
Docker Hub images (Nov 18) quoted '300 honeypot images' and stayed under Reported
exploitation with the doubt on it, and the Nov 16 shadow review put VulnCheck's
honeypot and canary sightings under Attackers probing. The model is not the only gate: the quote must be the item's own words (the check below)
and must pass that word guard. The bare noun 'exploitation' was a guard word on the
morning of 2026-11-17 and left the list that day: it names the activity as often as it
reports attacks, and the model quotes the very sentence that put the item in the lane.
BleepingComputer's Project Zero piece read as an attack report on 'in response to
AI-accelerated vulnerability discovery and exploitation', the read quoted that sentence
with 'no attack', and the word held it. The price: a wrong 'no attack' verdict that quotes
a sentence whose only attack word is the noun ('the exploitation of a now-patched flaw')
now moves its item. 'exploitation' is still a lane and scope word (since 2026-11-19 an
abstract phrase such as Project Zero's 'discovery and exploitation' no longer counts as a
lane word in the first place: see the lane section). Over the 13 'no attack'
verdicts saved Nov 2 to 17 the guard now moves 8 out, all rightly (marketing and research
pieces, a podcast post, the SignDrop post, Project Zero's policy change), moves 2 to
Attackers probing (the honeypot and canary sightings, since 2026-11-18), and keeps 3:
SecurityWeek's Node-RED piece, where the verdict was wrong, and Apple's patch note, both
on 'in the wild', and a sponsored post that should have moved (now Left out by its URL). The read runs
before the lanes and the priority marker are read, so a move reaches the page, the
marker and the saved story state alike; with no key, a failed call or `--no-summary`,
the word rules' lanes stand; a replay keeps the day's saved verdicts and their moves
even with model calls off. The joins made while linking (a KEV story, a vendor's only
attacked story) read the lanes before the second read, so a moved item may still have
joined a story. Since the code review of 2026-11-17 the read also checks the attack
reports joined on a vendor or product name that count as a change for a keyed story,
so a moved one stops counting.

An item moved out of Reported exploitation never counts toward priority (the analyst,
2026-12-01): it is not an agency or research item for the marker (not the first
research item, not what keeps a story or item with no ID worth watching, not version
2's input), and its headline is not matched against the team profile or the EO 14028
map. On Dec 1 SANS ISC's diary on a cryptographic weakness, moved out, still read as
the kernel story's first research item and sent CVE-2026-46300, in KEV since
Oct 28, to the top of Investigate today. A day whose only such item was moved keeps
the saved flag, as a shared roundup does, so the next own item is not 'first' again.
A moved retraction still counts as a correction. The read sends many items in one
prompt, so a wrong or steered move could take weight off another story's item: the row
then says so, 'Not counted: the item from SANS Internet Storm Center, which the AI
second read judged not a report of attacks; it adds no agency, research team or team
profile weight.' An item moved to Attackers probing counts like any other probing
report, research team and profile included.

- **Which items:** the ones whose own words put a story or row under Reported
  exploitation today, counted the way the lane counts. Posts on the story are included;
  a loosely joined headline that did not move its story is not, and neither is a story
  new today with only a KEV listing. Up to 30 a run; the page says how many more were
  not read.
- **Article text:** each news item's page is fetched (12-second timeout, 8 at a time)
  and its paragraphs kept, up to 5,000 characters. Scripts, navigation, headers,
  footers and asides are cut first. The `<article>` with the most text is used when it
  holds at least half of the page's paragraph text, else the whole page: The Hacker
  News uses `<article>` only for related-post cards, and the first trial got no text
  from any of its pages. A page that refuses the fetch (Cybersecurity Dive and Dark
  Reading answered 403 on 2026-11-01), times out or has under 200 characters of text is
  judged from its headline and feed summary, and the Left out page lists it as not
  fetched. Posts are their own text and are never fetched.
- **Verdicts:** attack, no attack or unclear. Relaying someone else's report counts as
  an attack item: an agency, vendor or research team saying a flaw is exploited, such
  as a KEV listing 'following active exploitation'. Research, benchmarks,
  proof-of-concept code, analysis of a tool, a patch or advisory, honeypot or sensor
  hits as the only evidence, and 'no evidence of exploitation' count as no attack. The
  prompt says to judge what the item reports, not whether the report is proven.
- **The check** (`summary.check_reads`, no model): a verdict stands only if it names an
  item in the list once, quotes three or more words copied from that item's headline,
  feed summary or fetched article (curly quotes, dashes and spacing aside), and gives a
  short reason. One that fails is dropped, counted on the Left out page and saved with
  its reason. A kept verdict records whether its quote came from the feed text or the
  article.
- **On the page:** a doubt becomes a note on the headline, row or post, such as "AI
  second read: no attack reported, citing 'they have no evidence of real-world
  victims' in the article", with "; moved out of Reported exploitation" when it moved
  the item, or "; moved to Attackers probing". A single item's row on the weekly page
  keeps the note too (since 2026-11-18), as its only note. The Left out page opens with the full read under its AI
  label: each doubt with its quote and the model's reason, the counts read and fetched,
  and the pages not fetched with why. An attack verdict adds nothing to the issue page.
- **Saved** as `lane_check` in `state/issues/YYYY-MM-DD.json`: every verdict with its
  quote, what was fetched and what was not.
- **Failures:** a failed call is recorded, no note is added, and the Left out page says
  the read did not run. A failed fetch costs that item its article text only. Without
  a key nothing is fetched and nothing leaves the machine. `--no-summary` skips it.
- **Tried on live feeds, 2026-11-01:** 20 items from the week, 15 with article text,
  all read as attacks, no doubts. The three Oct 30 items still in the feed cache (the
  Gemini 4 Carbon benchmark, Talos on NIK C2, The Register's 'Skynet mode') all read as
  no attack, each quoting the article. Before the wording on relayed reports, the read
  doubted The Register's "CISA confirms PHP2Shell under attack" because the article's
  own detail was honeypot shells.
- **Cost:** one call a run. The 20-item trial used about 15,000 input and 1,700 output
  tokens, about 1.8 cents on 3.8 Flash's 2026 rates ($0.75 in, $3.75 out per million
  tokens), most of it the article text. The run prints its token counts.

## Keeping roundups, guides and roll-ups out

Roundups, sponsored guides and patch roll-ups use vulnerability vocabulary without
being coverage of one flaw. These rules keep them out:

- **Title patterns** in `keys.json` under `noise`, grouped as roundup, guide or
  promotion, and patch roll-up. This does most of the work: The Hacker News labels its
  own digests "Weekly Recap" and its sponsored posts "Expert Guide" or "Webinar",
  SecurityWeek runs a "CISO Conversations" interview series, and vendor blogs post
  "How Rapid7 InsightGovCloud Supports BOD 22-01 Compliance", which names exploited
  vulnerabilities and would otherwise sit in the Reported exploitation lane.
- **Vendor must appear in the headline**, not merely in the summary. A vendor in the
  summary is often a citation: "CISO's Expert Guide to Agentic Pentesting" became a
  Google Cloud story purely because its blurb reads "(Mandiant, part of Google Cloud)".
  A distinctive product name can key a story on its own, so a WooCommerce headline
  still works without the word WordPress, but only at six characters or more and not
  from the `generic_products` stoplist, or ONE, CA, ARM and NSA would all fire.
- **Strong signals only.** Weak words like patches, fixes, update and advisory let
  "Microsoft fixes broken Excel copy and paste" through as a vulnerability story.
  Signals match as whole words, plurals allowed: as a plain substring, "rce" fired
  inside "source" and "commerce" and made a Microsoft strategy piece a story.
- **Too many CVEs is a bulletin.** An item listing more than `max_cves_per_item` IDs
  goes to the Left out page instead of opening a story per ID.
- **Three vendors in the headline is a roundup.** A headline naming
  `max_vendors_per_item` vendors or more ('Adobe, Veeam, Juniper Networks Patch
  Critical Vulnerabilities') goes to Left out. The count reads the headline only since
  2026-11-18: it read the summary too, and the Optimizely supply chain attack (Nov 17)
  lost BleepingComputer's and SecurityWeek's pieces to Left out as 'Names 3 vendors,
  reads as a roundup' because their summaries list Zoom, GitLab and Salesforce among
  the 178 sites hit. Over the items saved Nov 2 to 18 the change frees those two and
  nothing else.
- **A roundup keeps no IDs.** Since 2026-11-02 a roundup (a weekly recap, a wrap-up,
  a news digest) goes to the Left out page even when it names CVEs, and adds no item or
  source to a story that holds them. The analyst wants recaps off the page, and under
  the cap Rapid7's Oct 23 Metasploit Wrap Up opened seven one-item stories under New
  flaws. A Metasploit Wrap Up has its own label, exploit module roll-up: no IDs either,
  but one row under Research listing its CVE IDs rather than Left out, on the analyst's
  pick, since a public module is exploit development and the priority marker reads it.
  Guides, sponsored pieces and patch roll-ups still keep their IDs. Risky Business News
  bulletins stay: the run reads only their headline, which names the lead story.
  Because a roundup now loses its CVEs, two loose patterns were narrowed the same day
  after a code review: a wrap-up is one whose headline starts with 'Wrap-up', ends with
  it or puts a colon after it, or a weekly, news, security or monthly wrap-up, and 'and
  12 more' counts only before stories, news, items or headlines. 'Cisco zero-day
  exploited, and 3 more flaws patched' keeps its CVE. No saved headline changed label.

- **Court and business news is out.** Arrests, sentencing, seizures, sanctions,
  funding rounds, launches out of stealth and IPO filings match `noise` title patterns,
  and sponsored posts match `noise.url_patterns` on the link (The Register's
  `/partner-content/` paths and `partner-content-` slugs) or `noise.author_patterns` on
  the feed's author field: BleepingComputer marks paid pieces only there, as 'Sponsored
  by TryHackMe' on an ordinary `/news/security/` link. The author check and the
  stealth phrases were added 2026-11-01, after 'From Beginner to Bug Hunter' and
  'Northstar Security Exits Stealth With $7M' reached that day's page on the word
  'vulnerability' in their summaries. Court rulings ('acquitted', 'clears ... of ...
  charges') and products taken 'out of preview' joined them on 2026-11-18, after
  BleepingComputer's 'Court clears brothers of $25 million Ethereum crypto heist
  charges' (Nov 17) sat under Reported exploitation on 'exploited' in its summary and
  SecurityWeek's 'Microsoft Takes Perception Agentic Security Platform Out of Preview'
  (Nov 18) sat under New flaws. These
  beat every signal except an exact ID: "affiliate who exploited Fortinet flaws
  gets 70 months in prison" is court news. An item with a CVE still keys its story, but
  a sponsored item never contributes a name, and a roundup contributes nothing.

Filtered items are **not dropped**. They appear on the Left out page with the
reason, so a wrong rule is visible rather than silent. If something there belongs
above, edit `noise` or `scope` in `keys.json`.

## The scope gate

The digest covers vulnerabilities and their exploitation only (decided 2026-10-28). An
item that matched no key is **in scope** when it carries a strong signal or one of the
`scope` signals in `keys.json`:

- **Supply chain:** words that report an attack on their own (supply chain attack or
  compromise, malicious package, typosquat, Magecart, trojanized, malicious update or
  version), or a place (GitHub token or repo, npm package, release pipeline, analytics
  script, extension marketplace) beside an attack word (worm, stolen, hijack, tampered,
  and the like) in the same sentence, in an item whose headline names no flaw. These
  incidents rarely get a CVE or name a flaw class. The gate reads them exactly as the
  Supply chain group does, with its negations and its flaw check, so the two agree; until 2026-11-01 a place counted alone, and GitHub's npm firewall launch was
  in scope on 'malicious packages' in 'Block Malicious Packages'. The trojanized and
  malicious-update words were added on 2026-10-30, when three of four outlets' pieces on
  the trojanized Claude Code extension on the Cursor marketplace went to Left out.
  'backdoor' alone stays off: that week it also let in a GPU-mining malware campaign.
- **Exploitation:** exploitation, in the wild. 'hijack' was dropped on 2026-10-30: in
  one week it let in only items with no flaw (malware hijacking GPUs, AI-made phishing
  pages, an AI agent hijacking other models, cameras taken over through weak passwords).
  'Hackers hijack Convertr analytics script', the case it was added for, is caught as
  supply chain. 'in the wild' counts only when the item also names an attack, an
  exploit or a flaw (since 2026-11-01): Talos's 'observed a new AI-integrated
  command-and-control (C2) framework in the wild' named a tool, not a flaw.
- **Research:** Pwn2Own, VM escape, critical or severe bug.

Scope signals only decide whether an item is on the page. They never open a vendor
story, because supply chain headlines name the victim's vendor: "Microsoft links
Storm-0940 to ConnectWise supply chain attack" would otherwise become a Microsoft story.

Everything else goes to **Left out**, grouped under a label from `scope.left_out_labels`:
attack or breach with no flaw named, phishing or malware with no flaw named, policy,
law or industry, or no flaw or exploitation named. Labels describe; they never keep or
drop anything. On the 2026-10-22 to 29 feeds the gate kept 86 of 183 items: 52 in
stories and 34 in the maintenance queue.

A patch roll-up is **rescued** when its headline singles out a specific or exploited
flaw and is about a handful of fixes: "Apple Patches 2 Exploited Zero-Days" is coverage
of two flaws and stays. A headline that names a scheduled batch (Patch Tuesday, a
Critical Patch Update, a security bulletin, a monthly security update) or counts more
than nine fixed flaws is never rescued, whatever else it names (the analyst's call,
2026-11-11). Before that, "Microsoft November 2026 Patch Tuesday fixes 1,235 flaws,
Outlook zero-day" and The Register's "over 1,000 bugs but only one zero-day" piece were
rescued on 'zero-day', carried no CVE ID, and AI grouping made them a "November, Patch
Tuesday" card under Reported exploitation. A count with a decimal point is a CVSS
score, not a count, so "Red Hat Patches 9.8-Rated Linux TCP RCE Flaw" is no roll-up.
The rescue is scoped to the roll-up category, never to roundups, or "Weekly Recap:
Cisco 0-Day" would rescue itself.

One rule was tried and removed: excluding feed categories. Categories are topic tags
rather than content types, Dark Reading publishes none at all (nor did The Hacker News
through FeedBurner; its own feed, read since 2026-11-17, tags topics), and
the rule's only effect on the 2026-09-21 run was to filter a North Korean campaign
story that BleepingComputer had tagged CryptoCurrency. The strong-signal gate already
keeps off-topic items out.

## The maintenance queue

In-scope items that matched no key are listed at the top of the Left out page, "In
scope, not linked to a story", as well as on the issue page under Single items. Usually
the vendor, product or flaw name is missing from `keys.json`, and adding it there turns
them into stories on the next run. Some are kept apart on purpose: a key for the
trojanized Claude Code extension rows would loose-join them into the 'Anthropic Claude'
story. The page says both in plain words, without naming the file. Items the AI
grouping puts in a group leave this list for that issue; the group's card and the
issue's saved `ai_groups` record are where they show, and a group that recurs is a
sign a rule or key is missing.

This exists because the BIND item looked like a filter problem and was not. It carries
no CVE ID anywhere in the feed and BIND was absent from the vendor list, so even
unfiltered it would have been a row not linked to a story. A gap in the list is invisible unless
the digest points at it.

The first run of the queue surfaced Parallels Desktop, BragJack, Shai-Hulud and
CrowdSec as real coverage with no matching key. Curating from it is the analyst's job;
the digest only shows the candidates.

## Known gaps in detail

The README lists the main gaps in short. These are the cases behind them, and the
smaller operational gaps it leaves to this page.

- **CVE IDs come mostly from one outlet's feed.** The 2026-10-31 run left 12 of its 23
  news items unlinked to a story. Three of its splits were fixed that day and the saved
  issue regrouped: Drupal Commerce had shown as three rows, only one with its CVE; a
  TeamViewer headline had sat beside its own story; and BleepingComputer's 'CISA says
  max severity GitLab flaw now exploited' had sat beside the GitLab KEV story. What still
  stays apart is a headline that names only a vendor with many products and no CISA
  listing, because on the backfill run that join would have put a Google AI benchmark
  piece into the Google Brotli story. Since 2026-11-11 a story grouped by vendor and
  product alone has its articles read for the CVE each names first, early and most
  often, after three outlets' pieces on a Chrome zero-day sat on a card reading 'No CVE
  id in coverage' while every article named the ID. Since 2026-11-12 an item no story
  holds that reports attacks or probing is read the same way: SecurityWeek's 'Recently
  Patched Barracuda Vulnerabilities Exploited in Attacks' had no ID in its feed text, so
  it sat as a row under Reported exploitation while the Barracuda ESG story, listed in
  KEV, stayed under New flaws.
- **Incidents with no ID are grouped by a model, not a rule.** Four outlets' reports on
  the trojanized Claude Code extension were four rows under Supply chain on 2026-10-31,
  because a key for them would have pulled them into an unrelated Anthropic story. The
  AI grouping added that day made them one card on the terms 'Claude Code' and
  'Cursor'; the same test grouped two WordPress pieces on 'WordPress' alone.
- **A softer join can bring in a second flaw.** In the 2026-10-31 issue,
  BleepingComputer's Linux kernel MPTCP flaw joined the KEV story for a different kernel
  CVE on the product name Linux Kernel, which filed it in that story's lane.
- **Two runs a day.** Until 2026-11-23 there was one run a day: the first reports on the
  trojanized Claude Code extension came out after the 2026-10-30 issue was made, so they
  appeared a day later.
- **The scope gate reads very little text.** Kevin Beaumont's posts on the Claude Code
  extension compromise went to the Left out page, because they named no flaw, while
  Microsoft's post on the same incident reached the Social posts panel. Paid pieces are
  a second case: The Hacker News marks partner content nowhere in its feed (all 50
  items on 2026-11-01 carried one author line and no categories), so a partner piece
  reads as news unless its headline gives it away.
- **X instances come and go.** Of 23 Nitter instances probed on 2026-11-12, five served
  full feeds; the big ones (nitter.net, xcancel.com) shut down in Aug and Sep 2026. By
  2026-12-02 three of those five had gone (one refused, one redirected to ruf.st, one
  no longer resolved), and the list is now four.
  When none answers, the Sources panel says so and the issue goes out without those
  posts. With one instance up, X posts still show but only for a CVE or flaw word.
- **A busy account outruns its feed.** A profile feed holds about 20 posts. Dark Web
  Informer posted about 28 a day on Mastodon, so a daily run missed some; the Sources
  panel marks a feed that may have dropped posts since the last run. Its X account is
  busier still, which is why its website is read instead (since 2026-12-02).
- **A parked account looks quiet, not broken.** Dark Web Informer's Mastodon feed went
  on serving its last 20 posts after the account was parked on 2026-11-22, so the
  Sources panel showed it as quiet for 10 days, never as failed or abandoned. Only its
  profile said it had stopped.

## What the first runs taught

**CVE IDs come from one source.** 11 of 12 CVE-bearing items were The Hacker News,
which puts IDs in its summaries. Dark Reading, BleepingComputer, SecurityWeek and ISC
mention IDs in article bodies the feed does not carry. Closing that means fetching
bodies for items that look vulnerability-shaped, which is not built.

**Roll-ups that carry a real finding are collateral.** "BIND 9 Update Fixes 14 Flaws,
Including an Unauthenticated Crash Over DNS-over-HTTPS" is filtered as a roll-up
because it matches `fixes \d+`, though the crash it names is worth seeing. It is
listed on the issue page under Patch roll-ups, so the cost is a glance rather than a
miss. The same holds for an exploited flaw that only roll-ups mention: on 2026-11-11
the exploited Outlook zero-day had no CVE ID in any item, so it showed only as Patch
roll-up rows under New flaws, with no Reported exploitation card, until an item about
it alone arrives.

**Generic nouns are not products.** "plugin" and "theme" as WordPress product hints
split one flaw into three stories. Product hints have to be real product names.
