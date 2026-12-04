# Bugatu

Bugatu is the daily vulnerability-intelligence read I built for my own triage. Twice a
day it collects vulnerability and exploitation coverage from 31 feeds (CISA's KEV catalog
and CERT-EU, security news outlets, vendor research teams, and researchers on Bluesky,
Mastodon and X), groups it into stories of one flaw or campaign each, and files each
story by what the coverage reports, from reported exploitation down to research. It
answers one question: which stories and CVE IDs get my time today.

**[Browse the snapshot](https://nguyenaax.github.io/bugatu/)** ·
**[A daily issue (Nov 28)](https://nguyenaax.github.io/bugatu/2026-11-28.html)** ·
**[What it left out (Nov 28)](https://nguyenaax.github.io/bugatu/2026-11-28-left-out.html)** ·
**[A CVE report (NetScaler)](https://nguyenaax.github.io/bugatu/reports/CVE-2026-88779.html)**\
**[The daily run as a diagram](https://nguyenaax.github.io/bugatu/bugatu-workflow.html)** ·
**[How it works](docs/how-it-works.md)**

> The pages are a static snapshot of 27 daily issues, Oct 31 to Nov 28, 2026, from a tool
> I'm still building and run every day. [Snapshot notes](#snapshot-notes) at the end say
> how they were made.

## What it does

1. **Collects, and keeps a record of what it leaves out.** It pulls the 31 feeds at 9 AM
   and 5 PM ET, and the 5 PM update marks what it added or moved. Every new item it
   keeps off the page is listed on that day's Left out page with the reason.
2. **Sorts by what is reported, not by how loud it is.** Stories go in four lanes:
   Reported exploitation (with supply chain attacks as a group inside it), Attackers
   probing, New flaws, and Research and exploit development. A CISA KEV listing is a
   chip, not a lane, and a KEV panel shows which recent listings the coverage missed.
   The daily issue never orders stories by how much coverage they get.
3. **Uses AI for three bounded steps, each checked by code.** Gemini Flash groups the
   items that no rule has linked, rereads the items that put a story under Reported
   exploitation (up to a set number a run), and drafts a cited summary. A summary
   sentence whose names, numbers, IDs or dates are not in its cited source is dropped,
   never reworded.
4. **Feeds my CVE research.** A story whose CVE has a published report links to it: the
   snapshot carries the 7 AI-drafted reports published from my research to
   [cve-reports](https://github.com/nguyenaax/cve-reports). On my own computer, a
   private desk layer also says when the coverage has moved past a report and queues
   the research to update. That layer is off in this repo.

## Design choices and why

![A story card from the 2026-10-31 issue](assets/sample-card-2026-10-31.png)

*A story card from the 2026-10-31 issue. PHP2Shell, with its CISA KEV listing, the cited
AI summary, both outlets' headlines, and researchers' posts quoted as written, cut to
two lines where they run long: Kevin Beaumont posted on real-world exploitation
incidents, while Wordfence, via Catalin Cimpanu, had found no hacked WordPress site.*

- **Every source keeps its own words.** Each outlet's headline is listed as written,
  and social posts are quoted as written, cut to two lines with a 'more' button where
  they run long. Sources
  that disagree sit side by side with their dates and are never reconciled. *On the
  page:* the headlines and the post rows on each card.
- **Claims are attributed, not asserted.** Each card says why it is in its lane and who
  said so, such as "Reported as exploited by The Register and SecurityWeek", and each
  headline that put it there quotes the words that did. A wrong reason shows without
  opening the article. *On the page:* the lines under each card's summary, and the grey
  notes under "How this was sorted" on each card.
- **A KEV listing is a tag, not a verdict.** CISA counts attempted exploitation, a
  honeypot hit included, so a listing does not show that anyone was attacked. A story
  goes under Reported exploitation only when an outlet, vendor, agency or social post
  reports attacks. A KEV-listed flaw whose coverage reports no attack sits under New
  flaws with its chip, and the disagreement stays on the page as a reason to look
  closer. *On the page:* the KEV chip on cards and rows.
- **A supply chain attack is a reported attack.** A poisoned package or a stolen token
  is an attack that rarely exploits a flaw or gets a CVE, so supply chain attacks are a
  group inside Reported exploitation rather than a lane beside it. A supply chain item
  that reports no attack, such as GitHub's npm firewall launch, goes to the Left out
  page. *On the page:* the Supply chain group under Reported exploitation.
- **Nothing is dropped silently.** A cut is a call that can be wrong, so each one is
  shown with its reason where it can be checked and fixed. Only items already seen, or
  older than the 7-day window, are skipped without a listing. *On the page:* the Left
  out link in each issue's footer.
- **Gaps against the authoritative list show.** The KEV panel lists the entries CISA
  added recently and marks each one "in a story", "in a Metasploit roll-up", "in a patch
  roll-up" or "no coverage". *On the page:* Added to CISA KEV, in the right column.
- **Coverage is not priority.** Media volume tracks newsworthiness, not danger, so the
  daily issue never orders stories by coverage. The weekly issue is a look back, so it
  runs the most-covered stories first and says that is coverage, not priority. *On the
  page:* the weekly page's sort line and the week in brief.
- **No source is verified here, so none is singled out as unverified.** Nothing here checks an
  outlet's claim or a post's; that is a report's job. So a social post reporting
  attacks counts toward Reported exploitation like an outlet's report, named as a post,
  though a post never opens or names a story. Sensor networks such as GreyNoise and
  Shadowserver see exploitation mostly on honeypots, so their sightings put a story
  under Attackers probing unless they name victims. *On the page:* the post rows and the
  lane lines that name posts and sensor networks.
- **The AI text is cited condensation, checked by code.** Each summary sentence names
  one source, and code checks that every name, number, ID and date in it appears in
  that source's text. The check cannot catch a false claim built only from the source's
  own words, so the headlines stay on the card to read against. A second AI read
  rechecks each item that put a story under Reported exploitation and can move it out,
  but only on a quote of the item's own words that a word check accepts. *On the page:*
  the AI-drafted block on cards, the week in brief, and the "AI second read" notes,
  listed in full at the top of the Left out page.
- **Joins are exact or labeled.** An item joins a story on a CVE, an advisory ID or a
  flaw name. A softer join, on a KEV product name or a vendor and product, is noted on
  the item, and an article that links a same-day research or agency report joins that
  report on one card. Items no rule links can be grouped by AI, but code keeps a group
  only on the terms found in every item's own text, and such a group never joins a
  story with an ID. *On the page:* the grey notes under "How this was sorted", the
  "Grouped by AI" chip with its shared terms, and the "Linked:" line on a link card.
- **A tip sheet, not evidence.** A digest link can say a CVE is worth a look. Research
  cites the primary records, never the digest.

These calls are mine: the lanes, the word lists in `scripts/keys.json`, and what each
check must catch. I directed Claude Code, which wrote the code. Since mid-November
2026, every change has gone through a pull request with the test suite run on it.

## Known gaps

- **CVE IDs come mostly from one outlet's feed.** Most outlets' feeds carry a headline
  and a short summary with no CVE ID, so their pieces on a flaw can stay as separate
  rows. A story grouped by vendor and product alone, and an attack report no story
  holds, have their articles read for the CVE they name, marked 'from the article text'.
  A headline that names only a vendor with many products, and no CISA listing, still
  stays apart, because joining it would pull unrelated pieces into that vendor's story.
- **Incidents with no ID are grouped by a model, not a rule.** The AI grouping's check
  proves the items share the words, not that they share the incident. The terms are on
  the card so a thin basis shows.
- **A softer join can bring in a second flaw.** A headline joined on a product name,
  such as Linux Kernel, can bring a different flaw in that product into a story and its
  lane. The item says how it joined, but the story then holds two flaws.
- **Two runs a day, not a live feed.** Coverage published after the 5 PM ET update
  waits for the next morning's issue, and so do runs after the date flip and items a
  feed lists late.
- **The scope gate reads very little text.** It judges each item by its headline and
  feed summary, so a post about an attack that names no flaw goes to the Left out page,
  and a paid piece reads as news unless its headline gives it away.
- **X comes through volunteer Nitter instances.** The paid X API was declined, so the
  three accounts that post on X alone are read from public Nitter instances, which
  could make up a post. A post counts as a researcher's drop only when two instances
  served the same text, and no X post moves a lane or reaches the AI summary.
- **Misses are only the ones noticed.** There is no second source of truth to measure
  recall against, so a miss is known only when I happen to see the story elsewhere.

The cases behind each gap, and the smaller operational ones (instance uptime, busy
accounts that outrun their feed), are in
[How it works: Known gaps in detail](docs/how-it-works.md#known-gaps-in-detail).

## How it's built

A Python script, run by Windows Task Scheduler at 9 AM and 5 PM ET. Every step is
deterministic except three optional Gemini Flash steps, the grouping, the second read
and the summary, and code checks the output of each.

[![The daily run as one flow diagram, from the scheduled start to the written pages](assets/bugatu-workflow.png)](https://nguyenaax.github.io/bugatu/bugatu-workflow.html)

*Dashed amber boxes are the optional Gemini steps, with the code check on each to their
right. Select the image for the full page.*

1. Fetch 31 RSS, Atom and JSON feeds. A feed that fails is reported on the page; only
   the X feeds try another instance.
2. Keep vulnerability, exploitation and supply chain coverage. Everything else goes to
   the Left out page with its reason.
3. Link items into stories by CVE, advisory ID, flaw name, KEV product name, or vendor
   and product, and carry story state across days. Word rules give each item its lane
   from what it reports, today or on an earlier day.
4. Optionally have Gemini Flash reread each Reported exploitation item, with its
   article's text where the page can be fetched, and flag the ones that report no
   attack. A flag must quote the item's own words, and a word check decides whether it
   moves the item.
5. Mark the stories to investigate today, by rules that never count coverage, for the
   Investigate today panel, and join an article to the same-day report it links.
6. Optionally ask Gemini Flash to group the items no rule linked, and keep a group only
   on the terms it names that are in every item.
7. File each story and group in its lane. Supply chain attacks are a group inside
   Reported exploitation. A KEV listing is a chip, not a lane.
8. Optionally draft the cited summary with Gemini Flash, and check every sentence.
9. Write the daily issue, its Left out page, the week's page (Sunday to Saturday), the
   report pages and an index, each as one self-contained HTML file.

Each issue saves the feed items it was made from, so a rule fix can be replayed over
past issues (`--replay`) instead of fixed by hand: the originals are backed up first,
model output whose input is unchanged is kept, and a remade page says so in its footer.

A story card whose CVE has a published report shows that CVE's chip in solid teal,
linking the report's page in Bugatu, with the report's Exploitation Status and Zero-Day
under the chips; a Recent reports panel sits above the CISA KEV panel. Each report page
puts the report's CVSS scores at the top and links back to the cards of the stories
that carry its CVE. The pages read the published reports from a local clone of
cve-reports (`scripts/published.py`, `scripts/reportpages.py`).

The private desk layer runs only on my computer, beside my CVE research folder, and is
off in any checkout without that folder, this one included; the public pages carry
none of it.

The matching words live in `scripts/keys.json`, my curated lists. The offline checks
are the `scripts/test_*.py` files; `python scripts/run_public_tests.py` runs them all,
with no network and no saved state (`pip install -r scripts/requirements.txt` first).
How to run it, and every rule with the real case behind it:
[docs/how-it-works.md](docs/how-it-works.md).

## Snapshot notes

The pages at [nguyenaax.github.io/bugatu](https://nguyenaax.github.io/bugatu/) are a
snapshot of the issues from Oct 31 to Nov 28, 2026: 27 daily issues, each with its Left
out page, the week pages, and the AI-drafted CVE reports. Bugatu is still being built:
the rules changed often over those weeks and are still changing, and
[How it works](docs/how-it-works.md) dates each change. Each issue shows the rules of
the day it was made, or of the replay its footer names, drawn in the look of one
render, so the snapshot shows the tool part way through its build. Nov 26 and Nov 27 have no issue: the computer was off for the
scheduled runs, and the make-up runs that started late that night were turned away
after the date flip. The feed list grew from 25 to 31 over those weeks, and the 5 PM
update started on Nov 23; before that there was one issue a day.

The pages were rendered on December 4, 2026 from the commit
named in `site/snapshot.json`, a commit of my private source repository, from which this
code was exported. A page remade by a replay names, in its footer, the commit that remade it,
also in that private repository. The snapshot is not live: my private daily run goes
on, and publishing it live is a later step. `scripts/public_render.py` rendered the
pages from copies of the saved issues with the private layer off, and
`scripts/public_checks.py` checked them for private paths, names, keys and links before
they shipped, and `scripts/public_export.py` built this repo from those pages and the code
of the same commit. Before the render, an AI review read every AI-drafted sentence and every
printed post against its source; the sentences that failed, and one post I chose to
remove, were taken off the pages: 11 of the 258 AI-drafted sentences and 1 of the 597 posts were removed.

## License

The code and docs are MIT licensed (see `LICENSE`), copyright nguyenaax. The headlines,
feed text and posts quoted on the pages belong to their outlets and authors, and the CVE
report text belongs to [cve-reports](https://github.com/nguyenaax/cve-reports), under
CC BY 4.0.
