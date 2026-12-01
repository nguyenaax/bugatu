# Bugatu

A daily read for one vulnerability-intelligence analyst. Every morning at 9 AM, and again
in an update at 5 PM ET that marks what it added or moved, Bugatu collects
vulnerability and exploitation coverage from 31 feeds (CISA's KEV catalog and
CERT-EU, security news outlets, vendor research teams, and researchers on Bluesky,
Mastodon and X), groups it into stories of one flaw or campaign each, and files each story
in one of four lanes, from reported exploitation, with supply chain attacks as a group
inside it, to research. It supports one decision:
which stories and CVE ids get the analyst's time today. The daily issue never orders
stories by how much coverage they get; the weekly issue puts the most-covered first and
says so. It does not verify what sources claim (it is a tip sheet, not evidence), and
it does not blend sources into one voice: every outlet keeps its own headline.

**Status:** Bugatu is still being built. The pages at
[nguyenaax.github.io/bugatu](https://nguyenaax.github.io/bugatu/) are a snapshot of its
issues from Oct 31 to Nov 28, 2026: 27 daily issues, each with its Left out page, the
week pages, and the AI-drafted CVE reports published from the analyst's research. The
rules changed often over those weeks and are still changing, and the dates below
('since 2026-11-17') mark many of those changes. Each issue shows the rules of the day
it was made, or of the replay its footer names, drawn in the look of one render, so the
snapshot shows the tool part way through its build, not finished. Nov 26 and Nov 27
have no issue: the computer was off for the scheduled runs, and the make-up runs that
started late that night were turned away after the date flip. The feed list grew from
25 to 31 over those weeks, and the 5 PM update started on Nov 23; before that there was
one issue a day. The pages were rendered on December 2, 2026 from the
commit named in `site/snapshot.json`, a commit of the analyst's private source repository,
from which this code was exported. The snapshot is not live: the analyst's private
daily run goes on, and publishing it live is a later step. Before the snapshot was
rendered, an AI review read every AI-drafted sentence and every printed post against
its source; the sentences that failed, and one post the analyst chose to remove, were
taken off the pages: 11 of the 258 AI-drafted sentences and 1 of the 597 posts were removed.

![A story card from the 2026-10-31 issue](assets/sample-card-2026-10-31.png)

*A story card from the 2026-10-31 issue. PHP2Shell, with its CISA KEV listing, the cited
AI summary, both outlets' headlines, and researchers' posts quoted as written, cut to
two lines where they run long: Kevin Beaumont posted on real-world exploitation
incidents, while Wordfence, via Catalin Cimpanu, had found no hacked WordPress site.*

## Design choices and why

- **Every source keeps its own words.** A card lists each outlet's headline as
  written, and social posts are quoted as written, cut to two lines with a 'more'
  button where they run long. Sources that disagree sit side by side with their dates
  and are never reconciled. *On the page:* the headlines and the post rows on each card.
- **Claims are attributed, not asserted.** Each card says why it is in its lane and
  who said so, such as "Reported as exploited by The Register and SecurityWeek", and
  each headline that put it there quotes the words that did, such as "Read as a report
  of attacks: 'exploited' in the headline". A wrong reason shows without opening the
  article. *On the page:* the lines under each card's summary, and the grey notes on
  headlines and rows, which sit under "How this was sorted" on each card.
- **A KEV listing is a tag, not a verdict.** CISA counts attempted exploitation, a
  honeypot hit included, as exploitation, so a listing does not show that anyone was
  attacked. A story goes under Reported exploitation only when an outlet, vendor,
  agency or social post reports attacks; a CISA listing shows as a "KEV" chip read from the
  whole catalog. A KEV-listed flaw whose coverage reports no attack sits under New
  flaws with its chip, and the disagreement is left on the page as a reason to look
  closer. *On the page:* the KEV chip on cards and rows.
- **A supply chain attack is a reported attack.** The lanes step down from attacks
  reported, to probing, to nothing reported yet. A poisoned package or a stolen token
  is an attack that rarely exploits a flaw or gets a CVE, so supply chain attacks are
  their own group, inside Reported exploitation rather than a lane beside it. An
  outlet's verb does not move one out ('hackers exploit', or 'scanning' in the
  summary), and a supply chain item that reports no attack is not in the group: GitHub's
  npm firewall launch, which blocks malicious packages, goes to the Left out page.
  *On the page:* the Supply chain group under Reported exploitation; on the weekly
  page, a Supply chain chip on those stories.
- **Nothing is dropped silently.** Every item kept off the page is listed on that
  day's Left out page under the reason, so a wrong call can be seen and fixed. *On
  the page:* the Left out link in each issue's footer.
- **Gaps against the authoritative list show.** The KEV panel lists the entries CISA
  added recently and marks each one "in a story", "in a Metasploit roll-up" (covered
  only by a Metasploit Wrap Up, since 2026-11-17), "in a patch roll-up" (named in a
  roll-up's headline, since 2026-11-17) or "no coverage". *On the page:*
  Added to CISA KEV, in the right column.
- **Coverage is not priority.** Media volume tracks newsworthiness, not danger, so
  the daily issue never orders stories by coverage. The weekly issue is a look back,
  and there coverage is the question: its story cards run most sources first, then
  most social posts, and the page says that is coverage, not a priority. *On the
  page:* the weekly page's sort line and the week in brief, which covers the
  most-covered stories, each with its source count.
- **No source is verified, so none is tagged as unverified.** Nothing here checks an
  outlet's claim or a post's; that is a report's job. So a social post reporting
  attacks counts toward Reported exploitation like an outlet's report, named as a post
  ("Catalin Cimpanu (Bluesky post)"). A post still never opens a story, names one or
  counts as coverage, and it sits beside stories as a row like a headline's. Until 2026-11-02 each
  post carried an UNVERIFIED tag, which wrongly implied the outlets' claims had been
  checked. Sensor networks are read differently: GreyNoise and Shadowserver see
  exploitation mostly on honeypots, the evidence that keeps a KEV listing from deciding
  a lane, so their sightings put a story under Attackers probing unless they name
  victims or compromised systems. *On the page:* the post rows, each with its
  platform's mark, and the lane lines that name posts and sensor networks.
- **The AI text is cited condensation, checked by code.** The optional summary gives
  each sentence one source, and code checks that every name, number, id and date in
  it appears in that source's text. A sentence that fails is dropped, never reworded.
  The check cannot catch a claim the source does not make that is built only from its
  own words, so the headlines stay on the card to read against. A second AI read
  checks each item that put a story under Reported exploitation, with its article's
  text where the page can be fetched, and flags one that reports no attack; the flag
  must quote the item's own words. Since 2026-11-17 a 'no attack' verdict also moves
  the item out of Reported exploitation, unless the quote itself has one of the lane's
  attack or probing phrases, a supply chain phrase, 'in the wild' or a honeypot word
  (bare 'exploitation' is not one: it names the activity as often as it reports
  attacks). Since 2026-11-18 a quote whose only such words are probing phrases, or
  that names a honeypot, sensor network or canary with no victim, 'in the wild', 'in
  attacks', 'under attack' or supply chain phrase, moves the item to Attackers probing
  instead. *On the page:* the
  AI-drafted block on cards, the week in brief, and the "AI second read" notes on
  headlines, listed in full at the top of the Left out page.
- **Joins are exact or labeled.** An item joins a story on a CVE, an advisory id or a
  flaw name; a CVE that only the article text named is noted as such. A softer join, on a KEV product name, a vendor and product, or a vendor
  CISA has just listed, is noted on the item, or once on the card when the whole story
  is grouped by vendor and product. Since 2026-11-19 an outlet's article that links a
  same-day research or agency report joins that report on one card, by code from the
  article's own links, titled by the report's headline. Items no rule links can still be grouped by AI:
  Gemini proposes the group and the terms its items share, and code keeps it only on
  the terms found in every item's own text (since 2026-11-23 a term most of the items
  hold but one lacks is left off the card instead of dropping the group, as long as a
  name that is more than a word for a kind of news remains; such a card never lifts its
  items to Watch). Since 2026-11-19 the card is titled by what
  was hit, in words copied from one of its headlines, else by its terms. Such a group
  never joins a story with an id.
  Since 2026-11-17, as a trial, social posts no story claims are offered too. A post the
  model matches is shown, labeled "Matched by AI on shared terms", and nothing else: it
  is not a source, does not move the lane, and is not summarized.
  *On the page:* the grey notes beside headlines, under "How this was sorted" on each
  card; the "Grouped by AI" chip on a card and on a weekly row, with the "Grouped by AI on
  shared terms" line; for a link card, the "Linked:" line, the "Original report" note and
  the "Linked to source" chip.
- **A tip sheet, not evidence.** A digest link can say a CVE is worth a look. Research
  cites the primary records, never the digest.

These calls are the analyst's. The code was written by Claude Code, directed by the
analyst.

## Known gaps

- **CVE ids come mostly from one outlet's feed.** Most outlets' feeds carry a headline
  and a short summary with no CVE id, so their pieces on a flaw can stay as separate
  rows. The 2026-10-31 run left 12 of its 23 news items unlinked to a story. Three of
  its splits were fixed that day and the saved issue regrouped: Drupal Commerce had
  shown as three rows, only one with its CVE; a TeamViewer headline had sat beside its
  own story; and BleepingComputer's 'CISA says max severity GitLab flaw now exploited'
  had sat beside the GitLab KEV story. What still stays apart is a headline that names
  only a vendor with many products and no CISA listing, because on the backfill run
  that join would have put a Google AI benchmark piece into the Google Brotli story.
  Since 2026-11-11 a story grouped by vendor and product alone has its articles read
  for the CVE each names first, early and most often, after three outlets' pieces on a
  Chrome zero-day sat on a card reading 'No CVE id in coverage' while every article
  named the id. Each such item is marked 'from the article text'. Since 2026-11-12 an
  item no story holds that reports attacks or probing is read the same way: SecurityWeek's
  'Recently Patched Barracuda Vulnerabilities Exploited in Attacks' had no id in its feed
  text, so it sat as a row under Reported exploitation while the Barracuda ESG story,
  listed in KEV, stayed under New flaws.
- **Incidents with no id are grouped by a model, not a rule.** Four outlets' reports
  on the trojanized Claude Code extension were four rows under Supply chain on
  2026-10-31, because a key for them would have pulled them into an unrelated
  Anthropic story. The AI grouping added that day, tried on that issue's unlinked
  items, made them one card on the terms 'Claude Code' and 'Cursor'. Its check proves
  the items share the words, not that they share the incident: the same test grouped
  two WordPress pieces on 'WordPress' alone. The terms are on the card so a thin basis
  shows.
- **A softer join can bring in a second flaw.** In the same issue,
  BleepingComputer's Linux kernel MPTCP flaw joined the KEV story for a different kernel
  CVE on the product name Linux Kernel, which filed it in that story's lane. The
  item says how it joined, but the story now holds two flaws. A story also keeps the
  vendor and product its items name for later days, so a later headline with no id
  about another flaw in that product joins it too, marked as a loose match.
- **Two runs a day, not a live feed.** Coverage published after the 5 PM ET update
  waits for the next morning's issue, and so do runs after the date flip (7 PM ET in
  winter, 8 PM in summer), a missed run until the next one, and items a feed lists late.
  Until 2026-11-23 there was one run a day: the first reports on the trojanized Claude
  Code extension came out after the 2026-10-30 issue was made, so they appeared a day
  later.
- **The scope gate reads very little text.** It judges each item by its headline and
  feed summary. A post about an attack that names no flaw goes to the Left out page:
  Kevin Beaumont's posts on the Claude Code extension compromise did, while Microsoft's
  post on the same incident reached the Social posts panel. The same goes for paid
  pieces: The Hacker News marks partner content nowhere in its feed (all 50 items on
  2026-11-01 carried one author line and no categories), so a partner piece reads as
  news unless its headline gives it away.
- **X comes through volunteer Nitter instances.** The paid X API was declined, so the
  three accounts that post on X alone are read from public Nitter instances' RSS,
  up to six tries a feed. Of 23 instances probed on 2026-11-12, five served full feeds;
  the big ones (nitter.net, xcancel.com) shut down in Aug and Sep 2026, and the
  instances' operators ask not to be scraped. When none answers, the Sources panel
  says so and the issue goes out without those posts. Any instance could make up a
  post, so a post counts as a researcher's drop only when two instances served the
  same text, and no X post moves a lane or reaches the AI summary. With one instance
  up, X posts still show but only for a CVE or flaw word. The X posts appear on the
  snapshot pages like any other post.
- **A busy account outruns its feed.** A profile feed holds about 20 posts. Dark Web
  Informer posts about 28 a day, so a daily run misses some; the Sources panel marks
  a feed that may have dropped posts since the last run.
- **Misses are only the ones noticed.** There is no second source of truth to measure
  recall against, so a miss is known only when the analyst happens to see the story
  elsewhere.

## How it's built

A Python script, run daily by Windows Task Scheduler. Every step is deterministic
except three optional Gemini Flash steps, the grouping, the second read and the
summary, and code checks the output of each:

1. Fetch 31 RSS, Atom and JSON feeds. A feed that fails is reported on the page; only
   the X feeds try another instance.
2. Keep vulnerability, exploitation and supply chain coverage. Everything else goes to
   the Left out page with its reason.
3. Link items into stories by CVE, advisory id, flaw name, KEV product name, or vendor
   and product, and carry story state across days. Word rules give each item its lane
   from what it reports, today or on an earlier day.
4. Optionally have Gemini Flash read each Reported exploitation item, Supply chain
   included, with its
   article's text where the page can be fetched, and flag the ones that report no
   attack. A flag must quote the item's own words. Since 2026-11-17 a 'no attack' flag
   whose quote has none of the lane's attack, probing or supply chain phrases,
   'in the wild' or a honeypot word moves the item out of the lane. This runs before
   anything else reads a lane.
5. Optionally ask Gemini Flash to group the items no rule linked, and keep a group only
   on the terms it names that are in every item. Groups last one issue; they are not
   saved as stories.
6. File each story and group in its lane on the page. Supply chain attacks are a group
   inside Reported exploitation. A KEV listing is a chip, not a lane.
7. Optionally draft the cited summary with Gemini Flash, and check every sentence.
8. Write the daily issue, its Left out page, the week's page (Sunday to Saturday) and
   an index, each as one self-contained HTML file.

Each issue saves the feed items it was made from, so a rule fix can be replayed over
past issues (`--replay`) instead of fixed by hand: the originals are backed up first,
model output whose input is unchanged is kept, and a remade page says so in its footer.

The AI-drafted CVE reports published from the analyst's research to
[cve-reports](https://github.com/nguyenaax/cve-reports) show on every page, each with its
own report page in Bugatu (`digests/reports/` in a run, `site/reports/` in the snapshot,
with a list of them all): a story card whose CVE has a published report shows that CVE's chip
in solid teal, linking the report's page, with the report's Exploitation Status and
Zero-Day under the chips, and a Recent reports panel sits above the CISA KEV panel. Each
report page shows the report's CVSS at the top, under the report date in one block of
facts, one row per score with its vector beside it (moved up from the report's Key
Facts), and links back to the cards of the stories that carry its CVE.
The pages read the repo's README index and the reports themselves from a local clone,
as last pushed (`scripts/published.py`, `scripts/reportpages.py`).

Off in this repo and on the public pages: on the analyst's own computer, an optional
private layer joins the stories to the
analyst's CVE research: a private desk page, linked from the masthead, shows each
report's Exploitation Status beside its story, says when the coverage has moved past
the research, and queues the research to update. On that computer, reports not yet
published also get the teal chip and a LOCAL ONLY row in Recent reports, linking a copy
on that computer; the public pages carry none of it. It is off in any checkout without that research folder, this one included.

The matching words live in `scripts/keys.json`, the analyst's curated lists. The
offline checks are the `scripts/test_*.py` files; `python scripts/run_public_tests.py`
runs them all, with no network and no saved state (`pip install -r
scripts/requirements.txt` first). How to run it, and every rule with the
real case behind it: [docs/how-it-works.md](docs/how-it-works.md). The daily run drawn
as one flow diagram, from trigger to written pages: [docs/bugatu-workflow.html](docs/bugatu-workflow.html)
(open it in a browser; GitHub shows its source).

The snapshot pages were rendered by `scripts/public_render.py` from copies of the saved
issues, with the private layer off, and checked by `scripts/public_checks.py` for private
paths, names, keys and links before they shipped. A page remade by a replay names, in its
footer, the commit that remade it: those commit ids refer to the analyst's private source
repository, from which this code was exported.

## License

The code and docs are MIT licensed (see `LICENSE`), copyright nguyenaax. The headlines,
feed text and posts quoted on the pages belong to their outlets and authors, and the CVE
report text belongs to [cve-reports](https://github.com/nguyenaax/cve-reports), under
CC BY 4.0.
