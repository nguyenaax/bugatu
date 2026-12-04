# -*- coding: utf-8 -*-
"""HTML pages for the threat media digest: the daily issue, its Left out page, the
rolling weekly issue, and the list of issues.

Takes the plain data digest.issue_data() builds and saves, never the feeds, so a page
can be re-rendered from a saved issue without fetching anything. Every string from a
feed is escaped, and a link is kept only when it is http or https: feed text is
untrusted, and these pages may be published.

The pages are self-contained: one stylesheet in the head, the masthead's Bugatu image
inlined as a data URI, and on the lane pages one short script that marks the lane in
view in the contents list. The script reads no feed text, and without it the page
still reads. Fonts come from Google Fonts with system fallbacks, so a page opened
offline still reads.
"""
import base64
import os
import re
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from html import escape
from urllib.parse import urlparse

import published  # the reports published to cve-reports: their Bugatu pages and list

TITLE = 'Bugatu'
# a 224px web copy of the character art, shown at half size so it stays sharp on 2x screens
MASCOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'assets', 'bugatu.webp')
# The analyst took the image off the pages for now (2026-11-02); True puts it back.
SHOW_MASCOT = False
FONTS = ('https://fonts.googleapis.com/css2?family=Archivo:wdth,wght@62..125,600..800'
         '&family=JetBrains+Mono:wght@400;600&family=Public+Sans:wght@400;500;600&display=swap')
SHOW_HEADLINES = 5

# The private research layer (desk.Overlay), set by digest.write_pages only while it writes
# the pages of a run on the analyst's own computer, and None everywhere else. While it is
# None, which is always the case without an analysis folder, every page renders exactly
# as it would without the layer.
LOCAL = None
# {CVE: report} published to the cve-reports repo on GitHub (published.py), set by
# digest.write_pages to the ones whose Bugatu report page it wrote (reportpages.py);
# public, so it shows with or without the private layer
PUBLISHED = {}
# The public showcase render (digest.render_pages, when DIGEST_PUBLIC is set): each daily
# card folds how it was sorted behind one 'How this was sorted' toggle, each single item
# or roll-up row with notes gets its own, a daily AI-grouped or link card shows the chip
# the weekly row shows, and a summary says how many sentences a review removed. Off, as
# on every private run, the pages print exactly as before (test_public_mode.py).
PUBLIC = False

# The light theme is toned down (the analyst, 2026-12-01: white cards on a near-white page
# read "like a flash bang"): the page is a mid grey-blue, cards an off-white a step lighter,
# so cards stand apart by lightness rather than hue, and the lane chip tints, lines and
# notes darken with them. Every text token keeps at least 4.5:1 on the surfaces it sits on.
# The dark theme below is unchanged.
CSS = """
:root{--bg:#D5DBE2;--panel:#E6EAEF;--ink:#131C27;--muted:#465261;--line:#B9C2CD;--rule:#CDD4DD;
--chip-line:#A9B4C2;--note:#D3D9E1;--note-ink:#3D4856;--link:#1E3A8A;--link-hover:#132A6B;--flag:#D3DBEC;
--switch:#CDD4DC;--kev-bg:#131C27;--kev-ink:#FFFFFF;--newtag-bg:#FDE047;--newtag-ink:#3A2C00;
--exploited:#A3410A;--exploited-bg:#F1DACA;--probing:#7A5200;--probing-bg:#EFE0BA;--new:#24507F;--new-bg:#D3DEEC;
--supply:#5E3A93;--supply-bg:#DFD5EC;--research:#0D615F;--research-bg:#CBE3E0;
--rep-fill:#EFA67A;--rep-ink:#3B1600;--rep-line:#C9682F}
@media (prefers-color-scheme: dark){:root{--bg:#0F141B;--panel:#18202A;--ink:#E6EBF1;--muted:#9AA6B4;--line:#2C3643;
--rule:#26303C;--chip-line:#3A4655;--note:#222C38;--note-ink:#C3CCD8;--link:#9DB8F5;--link-hover:#C3D4FA;--flag:#26335A;
--switch:#222C38;--kev-bg:#E6EBF1;--kev-ink:#131C27;--newtag-bg:#FEF08A;--newtag-ink:#3A2C00;
--exploited:#F0A070;--exploited-bg:#3A2418;--probing:#E2BE62;--probing-bg:#352B12;--new:#8DB4E2;--new-bg:#1A2A3C;
--supply:#C3A5EC;--supply-bg:#2B2140;--research:#7FD0CB;--research-bg:#14302E;
--rep-fill:#B08166;--rep-ink:#18202A;--rep-line:#B08166;color-scheme:dark}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font-family:'Public Sans','Segoe UI',system-ui,sans-serif;
font-size:15px;line-height:1.5}
a{color:var(--link)}a:hover{color:var(--link-hover)}
.wrap{max-width:1480px;margin:0 auto;padding-left:max(16px,env(safe-area-inset-left,0px));
padding-right:max(16px,env(safe-area-inset-right,0px))}
.mono{font-family:'JetBrains Mono',Consolas,monospace}
.display{font-family:Archivo,'Arial Narrow',sans-serif;font-weight:800;text-transform:uppercase;letter-spacing:.01em}
header.top{background:var(--panel);border-bottom:1px solid var(--line)}
header.top .wrap{padding-block:28px 22px;display:flex;flex-wrap:wrap;gap:18px 40px;align-items:flex-end;
justify-content:space-between}
.brand{display:flex;align-items:center;gap:18px}
.mascot{flex:none;width:112px;height:112px}
.kicker{margin:0;font-size:12px;letter-spacing:.08em;color:var(--muted)}
h1{margin:4px 0;font-stretch:72%;font-size:46px;line-height:1}
.dek{margin:0;color:var(--muted)}
.switch{display:inline-flex;padding:4px;border-radius:10px;background:var(--switch);gap:4px}
.switch a,.switch span{min-height:40px;display:inline-flex;align-items:center;padding:0 18px;border-radius:7px;
font-weight:600;text-decoration:none;color:var(--muted)}
.switch [aria-current]{background:var(--ink);color:var(--panel)}
.navs{display:flex;flex-direction:column;gap:10px;align-items:flex-end}
nav.days{display:flex;gap:4px;align-items:center}
.dbox,.wk{min-width:40px;min-height:44px;display:inline-flex;flex-direction:column;align-items:center;
justify-content:center;border-radius:7px;font-weight:600;font-size:15px;font-variant-numeric:tabular-nums;
text-decoration:none;line-height:1.1}
.dbox{border:1px solid var(--line);background:var(--panel);color:var(--ink)}
.dbox .dl{font-size:10px;font-weight:600;letter-spacing:.06em;color:var(--muted)}
a.dbox:hover{border-color:var(--link);color:var(--link)}
.dbox[aria-current]{background:var(--ink);color:var(--panel);border-color:var(--ink)}
.dbox[aria-current] .dl{color:var(--panel)}
.dbox.off{border-style:dashed;color:var(--muted);opacity:.55;font-weight:500}
.dbox.later{border-style:dotted;opacity:.4}
.wk{min-width:30px;color:var(--link);font-size:20px}.wk.off{color:var(--muted);opacity:.35}
nav.lanes{display:none;flex-wrap:wrap;gap:8px 10px;align-items:center}
.pill{text-decoration:none;display:inline-flex;gap:8px;align-items:center;padding:7px 12px;border-radius:999px;
font-weight:600;font-size:14px}
.pill .n{font-variant-numeric:tabular-nums}
.layout{padding-block:18px 40px;display:grid;grid-template-columns:240px minmax(0,1fr) 320px;gap:28px;
align-items:start}
main{min-width:0;display:flex;flex-direction:column;gap:40px}
aside{min-width:0;display:flex;flex-direction:column;gap:22px}
.toc{position:sticky;top:12px;gap:8px;padding:14px 8px}
.toc h2,.toc p{padding-left:10px}
.toc ol{margin:0;padding:0;list-style:none;display:flex;flex-direction:column;gap:2px}
.toc a{display:flex;gap:8px;align-items:center;padding:6px 8px;border-left:3px solid transparent;
border-radius:0 4px 4px 0;text-decoration:none;color:var(--muted);font-size:14px;font-weight:600}
.toc a:hover{color:var(--ink)}
.toc .swatch{flex:none;width:10px;height:10px}
.toc .n{margin-left:auto;font-size:12px;font-variant-numeric:tabular-nums}
.toc a[aria-current]{border-left-color:var(--lane);background:var(--note);color:var(--ink)}
.pill[aria-current]{box-shadow:inset 0 0 0 2px currentColor}
section.lane{display:flex;flex-direction:column;gap:14px}
.lane-head{display:flex;flex-wrap:wrap;gap:6px 14px;align-items:baseline;border-bottom:2px solid var(--ink);
padding-bottom:8px}
.swatch{width:12px;height:12px;border-radius:3px;align-self:center}
.lane-head h2{margin:0;font-stretch:80%;font-size:28px;line-height:1.1}
.lane-head .count{font-size:13px;color:var(--muted)}
.lane-head p{margin:0;flex-basis:100%;font-size:14px;color:var(--muted)}
section.group{border-left:3px solid var(--lane);padding-left:16px;margin-top:8px}
.group .lane-head{border-bottom-width:1px}
.lane-head h3{margin:0;font-stretch:80%;font-size:22px;line-height:1.1}
.toc li.sub a{padding-left:26px;font-weight:500}
.empty{margin:0;font-size:14px;color:var(--muted)}
article.card,.box{background:var(--panel);border:1px solid var(--line);border-radius:8px}
article.card{padding:18px 20px;display:flex;flex-direction:column;gap:12px;scroll-margin-top:12px}
.card-head{display:flex;flex-wrap:nowrap;gap:8px 12px;align-items:baseline;justify-content:space-between}
.card-head .flag{flex:none;white-space:nowrap}
.card-head h3{margin:0;font-family:Archivo,'Arial Narrow',sans-serif;font-stretch:88%;font-weight:700;font-size:23px;
line-height:1.15;text-wrap:balance}
.flag{padding:3px 9px;border-radius:999px;background:var(--flag);color:var(--link);font-size:12px;font-weight:600}
.flag.new,.newtag{background:var(--newtag-bg);color:var(--newtag-ink)}
.mark{display:inline-block;padding:1px 7px;border:1px solid currentColor;border-radius:4px;background:none;
color:var(--ink);font-size:12px;font-weight:600;white-space:nowrap}
.mark.moved{border-style:dashed;white-space:normal}
.card-head:has(.head-marks){flex-wrap:wrap}
.card-head:has(.head-marks) h3{flex:1 1 24ch}
.head-marks{margin:0;display:flex;flex-wrap:wrap;gap:4px 6px;justify-content:flex-end;align-items:baseline;
flex:0 1 auto}
.ptail .mark,.kev-row .mark,.inv-marks .mark{align-self:flex-start}
.inv-marks{display:flex;flex-wrap:wrap;gap:4px 6px;align-items:baseline}
.inv-kept{font-size:12px;color:var(--muted)}
.inv-kept-head{margin:10px 0 0;font-size:13px;font-weight:600;color:var(--ink)}
.edition{margin:4px 0 0;font-size:12px;color:var(--muted);max-width:80ch}
.ai .ai-when{display:block;text-transform:none;letter-spacing:0}
.ai .ai-when.stale{color:var(--ink);font-weight:600}
.chips{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.chip{padding:3px 8px;border-radius:4px;border:1px solid var(--chip-line);font-size:12px}
.chip.kev{background:var(--kev-bg);color:var(--kev-ink);border-color:var(--kev-bg);font-weight:600}
.chip.tag{font-weight:600}
.chip.link{border-style:dashed;border-color:var(--muted);font-weight:600}
a.chip.rep-id{display:inline-flex;padding:0;overflow:hidden;background:var(--research);border-color:var(--research);
color:var(--panel);font-weight:600;text-decoration:none}
a.chip.rep-id .rid{padding:3px 8px}
a.chip.rep-id .rtag{padding:3px 8px;background:var(--research-bg);color:var(--research);font-family:inherit;font-weight:700}
a.chip.rep-id:hover .rid,a.chip.rep-id:focus-visible .rid{text-decoration:underline}
a.chip.rep-id:focus-visible{outline:2px solid var(--research);outline-offset:2px}
p.rep-status{margin:0;display:grid;grid-template-columns:max-content minmax(0,1fr);gap:4px 8px;align-items:baseline;
font-size:13px;color:var(--research);padding-left:10px;border-left:3px solid var(--research)}
p.rep-status.one{grid-template-columns:minmax(min-content,max-content) minmax(max-content,1fr)}
.rs-lbl{font-size:11px;font-weight:700;letter-spacing:.02em;text-transform:uppercase}
.rs-all{grid-column:1/-1}
.rs-val{display:flex;flex-wrap:wrap;gap:0 10px;align-items:baseline;color:var(--ink)}
p.rep-status .mono{white-space:nowrap;color:var(--research)}
.zd{color:var(--muted)}.zd .zy{color:var(--ink);font-weight:700}
.zk{font-size:11px;font-weight:600;letter-spacing:.04em;text-transform:uppercase;color:var(--muted)}
p.rep-status .zk{color:inherit;letter-spacing:.02em}
.zdp{white-space:nowrap}
article.wrow{container-type:inline-size}
@container (max-width:300px){p.rep-status.multi>.mono,p.rep-status.multi>.rs-val{grid-column:1/-1}}
.panel.rep-panel{border-color:var(--research);border-top:4px solid var(--research)}
.panel.inv-panel{border-color:var(--exploited);border-top:4px solid var(--exploited)}
.inv-row a{text-decoration:none;color:var(--ink)}.inv-row a:hover strong{text-decoration:underline}
.inv-why{margin:2px 0 0;padding:0 0 0 16px!important;list-style:disc!important;font-size:13px;color:var(--muted)}
.inv-state{font-weight:600;color:var(--ink)!important}
.panel.inv-panel.inv-failed{border-style:dashed}
.nw{white-space:nowrap}
#investigate{scroll-margin-top:12px}
ul.rows li[id]{scroll-margin-top:12px}
.row-anchor{scroll-margin-top:22px}
ul.rows li:target,ul.rows li:has(.row-anchor:target){background:var(--note)}
ul.rows li:target .note,ul.rows li:has(.row-anchor:target) .note{background:var(--panel)}
.pill.inv-pill{background:var(--exploited);color:var(--panel);box-shadow:none}
.rep-row a{display:flex;flex-direction:column;gap:2px;text-decoration:none;color:var(--ink)}
.rep-row a:hover strong{text-decoration:underline}
.rep-row .top span{white-space:nowrap}.rep-row .rs-st{font-size:13px}
.gw{display:inline-block;padding:1px 8px;border-radius:4px;border:1px solid var(--chip-line);font-weight:700;white-space:nowrap}
.gw.g-confirmed{background:var(--exploited);color:var(--panel);border-color:var(--exploited)}
.gw.g-reported{background:var(--rep-fill);color:var(--rep-ink);border-color:var(--rep-line)}
.gw.g-suspected{background:var(--probing-bg);color:var(--probing);border-color:var(--probing)}
.gw.g-no-known{background:var(--note);color:var(--muted)}
.gw+.by,.rs-st .by{color:var(--muted);font-weight:400}
li>strong+.gw{margin-left:4px}
.counts{font-size:12px;color:var(--muted);font-variant-numeric:tabular-nums}
.aliases,.why{margin:0;font-size:14px}
.aliases .lbl{color:var(--muted)}
.aliases.name-conflict .lbl{color:var(--ink);font-weight:600}
ul.why{padding:0;list-style:none;display:flex;flex-direction:column;gap:3px;font-size:13px;color:var(--muted)}
ol.heads,ul.rows{margin:0;padding:0;list-style:none;display:flex;flex-direction:column}
ol.heads{border-top:1px solid var(--rule)}
ol.heads li,ul.rows li{display:grid;grid-template-columns:150px minmax(0,1fr);gap:2px 14px;padding:8px 0;
border-bottom:1px solid var(--rule)}
.src{font-size:13px;color:var(--muted);font-variant-numeric:tabular-nums}
.src strong{color:var(--ink);font-weight:600}
.head{min-width:0;display:flex;flex-direction:column;align-items:flex-start;gap:4px}
.head a{text-decoration:none;font-weight:500;overflow-wrap:anywhere}
.note{padding:1px 7px;border-radius:4px;background:var(--note);color:var(--note-ink);font-size:12px}
.meta{font-size:12px;color:var(--muted)}
details>summary{cursor:pointer;font-size:14px;font-weight:600;color:var(--link);padding-top:8px}
.box{padding:6px 20px 10px}
.box h3{margin:8px 0 2px;font-size:13px;font-weight:600;letter-spacing:.04em;text-transform:uppercase;
color:var(--muted)}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:16px 18px;display:flex;
flex-direction:column;gap:10px}
.panel h2{margin:0;font-stretch:85%;font-size:19px}
.panel p{margin:0;font-size:13px;color:var(--muted)}
.panel ul{margin:0;padding:0;list-style:none}
.kev-row{padding:8px 0;border-top:1px solid var(--rule);display:flex;flex-direction:column;gap:2px}
.kev-row .top{display:flex;justify-content:space-between;gap:8px;font-size:12px;color:var(--muted)}
.covered{color:var(--new)}.uncovered{color:var(--exploited);font-weight:600}
.feeds h3{margin:0;font-size:12px;font-weight:600;letter-spacing:.05em;text-transform:uppercase;color:var(--muted)}
.feeds{display:flex;flex-direction:column;gap:4px;padding-top:8px;border-top:1px solid var(--rule)}
.feeds li{display:flex;flex-wrap:wrap;justify-content:space-between;gap:0 10px;font-size:13px}
.feeds li>span:first-child{flex:1 1 8em}.feeds li>span:last-child{margin-left:auto}
.feeds li.long{padding-bottom:6px}.feeds li.long>span:last-child{padding-left:1.5em}
.feeds li span:last-child{color:var(--muted);font-size:12px;text-align:right}
pre.ids{margin:0;white-space:pre-wrap;font-size:12px;background:var(--note);padding:10px;border-radius:6px}
pre.ids span{white-space:nowrap}
footer{border-top:1px solid var(--line);background:var(--panel)}
footer .wrap{padding-block:18px 28px;display:flex;flex-wrap:wrap;gap:10px 32px;align-items:center;font-size:13px;
color:var(--muted);font-variant-numeric:tabular-nums}
footer strong{color:var(--ink);font-weight:600}
.page{padding-block:24px 40px;display:flex;flex-direction:column;gap:24px}
.page h2{margin:0;font-stretch:85%;font-size:24px}
.page p{margin:0;max-width:70ch;color:var(--muted)}
.wgrid{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(max(232px,calc((100% - 25px)/3)),1fr))}
.wgrid>.wrow:only-child{flex-direction:row;gap:18px}
.wgrid>.wrow:only-child .wside{flex:none;justify-content:center;padding:0 0 0 18px;border-top:0;border-left:1px solid var(--rule)}
article.wrow{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:14px 15px;min-width:0;
display:flex;flex-direction:column;gap:12px}
.wmain{flex:1 1 auto;min-width:0;display:flex;flex-direction:column;gap:8px}
.whead{display:flex;gap:8px 10px;align-items:flex-start;justify-content:space-between}
.newtag{flex:none;padding:2px 8px;border-radius:999px;font-size:12px;font-weight:600}
.wmain h3{margin:0;font-family:Archivo,'Arial Narrow',sans-serif;font-stretch:88%;font-weight:700;font-size:19px;
line-height:1.15;text-wrap:balance}
.latest{margin:0;font-size:14px;display:flex;flex-direction:column;gap:2px}.latest a{text-decoration:none}
.wside{display:flex;flex-direction:column;gap:6px;align-items:flex-start;padding-top:10px;border-top:1px solid var(--rule)}
.strip{display:flex;gap:3px}
.day{width:26px;height:26px;border-radius:4px;border:1px solid var(--line);display:inline-flex;
align-items:center;justify-content:center;font-size:12px;font-variant-numeric:tabular-nums}
.day.on{background:var(--exploited-bg);color:var(--exploited);border-color:transparent;font-weight:600}
.day.none{border-style:dashed;opacity:.6}
.day.later{border-style:dotted;opacity:.4}
a.day{text-decoration:none}a.day.on:hover{box-shadow:inset 0 0 0 2px var(--exploited)}
.day .dl{color:var(--muted);opacity:.6;font-size:11px}
.ai{border-left:3px solid var(--chip-line);padding:2px 0 2px 12px;display:flex;flex-direction:column;gap:4px}
.ai .ai-label{margin:0;font-size:11px;letter-spacing:.06em;text-transform:uppercase;color:var(--muted)}
.ai .ai-text{margin:0;font-size:14px;max-width:75ch;color:var(--ink)}
.ai ul.ai-text{padding-left:20px;list-style:disc;display:flex;flex-direction:column;gap:6px}
.ai ul.ai-text strong{font-weight:600}
.ai .cite{font-size:12px;white-space:nowrap}.ai .cite a{text-decoration:none}
.ai .ai-drop{margin:0;font-size:12px;color:var(--muted)}
.brief{gap:8px}.brief .ai{border-left:0;padding:0}.brief .ai .ai-text{font-size:15px}
ol.busy{margin:0;padding-left:20px;display:flex;flex-direction:column;gap:4px;font-size:14px}
ul.posts{margin:0;padding:0;list-style:none;display:flex;flex-direction:column;border-top:1px solid var(--rule)}
ul.posts li{display:grid;grid-template-columns:150px minmax(0,1fr);gap:2px 14px;padding:8px 0;
border-bottom:1px solid var(--rule)}
aside ul.posts li{grid-template-columns:minmax(0,1fr)}
.plat{width:14px;height:14px;margin-right:5px;vertical-align:-2px}
ul.posts blockquote{margin:0;font-size:14px;overflow-wrap:anywhere}
ul.posts blockquote a{text-decoration:underline;text-underline-offset:2px}
ul.posts blockquote.clamp{display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:2;overflow:hidden}
aside ul.posts blockquote.clamp{-webkit-line-clamp:3}
@media print{ul.posts blockquote.clamp{display:block;-webkit-line-clamp:unset;overflow:visible}.pmore{display:none}}
.pmore{align-self:flex-start;min-height:24px;padding:0;border:0;background:none;color:var(--link);font:inherit;
font-size:12px;font-weight:600;cursor:pointer}
.ptail{display:flex;flex-wrap:wrap;gap:4px 10px;align-items:center}
ul.posts .on{font-size:12px;color:var(--muted)}
ul.posts .on a{text-decoration:underline;text-underline-offset:2px}
.social-head{margin:0;font-size:13px;color:var(--muted)}
@media (max-width:1279px){.layout{grid-template-columns:240px minmax(0,1fr)}.toc{grid-row:1/span 2}
aside{grid-column:2}}
@media (max-width:1024px){.layout{grid-template-columns:minmax(0,1fr)}.toc{display:none}aside{grid-column:auto}
nav.lanes{display:flex;position:sticky;top:0;z-index:2;background:var(--bg);padding-block:10px}
section.lane,article.card,ul.rows li[id],#investigate{scroll-margin-top:110px}
.row-anchor{scroll-margin-top:120px}}
@media (max-width:760px){.navs{align-items:flex-start}}
@media (max-width:560px){ul.posts li{grid-template-columns:minmax(0,1fr)}.wgrid>.wrow:only-child{flex-direction:column;gap:12px}.wgrid>.wrow:only-child .wside{padding:10px 0 0;border-left:0;border-top:1px solid var(--rule)}h1{font-size:34px}.dbox{min-width:32px}.wk{min-width:22px}.mascot{width:72px;height:72px}ol.heads li,ul.rows li{grid-template-columns:1fr}}
"""

LANE_COLORS = {'exploited', 'probing', 'new', 'supply', 'research'}

# Eastern time, for the date-flip rule and every clock time the afternoon update shows. It
# comes from the IANA zone through zoneinfo, never a hand-written daylight saving rule (the
# analyst, 2026-11-18). Windows has no zone database of its own, so the venv needs the
# tzdata package (docs/how-it-works.md, Running it). The zone is loaded on first use, so a
# venv without tzdata still imports this module and fails only where a time is turned to ET.
EASTERN = 'America/New_York'


@lru_cache(maxsize=1)
def _eastern_zone():
    import zoneinfo
    return zoneinfo.ZoneInfo(EASTERN)


def eastern(dt):
    """dt (an aware datetime; a naive one is read as UTC) in US Eastern time, EST or EDT as
    the date has it."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(_eastern_zone())


def utc_time(when):
    """An aware datetime for a UTC time given as an ISO string (a trailing Z allowed), the
    issue's '2026-11-18 22:02 UTC' form, or an aware datetime."""
    if isinstance(when, str):
        s = when.strip()
        try:
            return datetime.strptime(s, '%Y-%m-%d %H:%M UTC').replace(tzinfo=timezone.utc)
        except ValueError:
            return datetime.fromisoformat(s.replace('Z', '+00:00'))
    if isinstance(when, datetime):
        return when
    # a number or a list in a hand-edited issue file: every reader has a fallback for
    # TypeError, so one bad stamp never fails the week's pages (code review of PR 3, F1)
    raise TypeError('not a time: %r' % (when,))


def et_clock(when):
    """'5:02 PM ET' for a UTC time: an ISO string (a trailing Z allowed), the issue's
    '2026-11-18 22:02 UTC' form, or an aware datetime."""
    t = eastern(utc_time(when))
    return '%d:%02d %s ET' % (t.hour % 12 or 12, t.minute, 'AM' if t.hour < 12 else 'PM')


def page_clock(when):
    """et_clock for what a page prints. Without Eastern time (a venv missing the tzdata
    package: zoneinfo raises ZoneInfoNotFoundError, a KeyError) it prints the UTC time,
    '22:02 UTC', so a page still renders and the run's own date-flip check fails closed
    as it is built to (digest.checked_run), instead of the render failing the run. A
    saved time that cannot be read raises, so the line it belongs to can fall back to
    its own words (edition_footer keeps 'Generated ...'); marks use mark_clock."""
    try:
        return et_clock(when)
    except KeyError:
        t = utc_time(when)
        if t.tzinfo is None:
            t = t.replace(tzinfo=timezone.utc)
        return t.astimezone(timezone.utc).strftime('%H:%M UTC')


def mark_clock(when):
    """page_clock for a mark: a saved time that cannot be read prints 'time unknown' (PR 3
    self-review), so one bad stamp costs its mark the time, not the page."""
    try:
        return page_clock(when)
    except (TypeError, ValueError, AttributeError):
        return 'time unknown'


def e(s):
    return escape(str(s or ''), quote=True)


# ---------------------------------------------------------------- the afternoon update's marks
#
# Since the afternoon update was switched on (2026-11-23):
# what an update added or moved says so in words, in an outlined label in the text color
# (.mark), never a lane color or a fill, so a reader who is partly color blind reads it by
# its words and its border (A2). Added has a solid border, Moved a dashed one. Every time
# is Eastern and comes from the issue's saved stamps, never the clock, so a re-render or a
# replay draws the same marks (A9). The weekly page draws none (F2).

def added_mark(when):
    """'Added 5:02 PM ET' for an item an update fetched."""
    return '<span class="mark added">Added %s</span>' % e(mark_clock(when))


def moved_mark(m, who=''):
    """'Moved from New flaws at 5:02 PM ET' for a move an update made (digest.update_moves),
    or 'Also placed here at 5:02 PM ET' for an item that only gained this place. who names
    the story it belongs to, on a merged row whose stories do not all share it."""
    text = ('Moved from %s at %s' % (m['from'], mark_clock(m.get('at'))) if m.get('from')
            else 'Also placed here at %s' % mark_clock(m.get('at')))
    return '<span class="mark moved">%s</span>' % e('%s: %s' % (who, text) if who else text)


def row_marks(r):
    """The marks on a headline, row or post: New story (a story first seen in an update),
    Added and Moved. A merged row (merge_group) whose stories differ names whose New story
    or Moved mark it is."""
    out = []
    if r.get('new_story'):
        out.append('<span class="flag new">New story</span>')
    elif r.get('new_story_of'):
        out.append('<span class="flag new">%s</span>' % e('New story: %s' % and_words(r['new_story_of'])))
    if r.get('added_at'):
        out.append(added_mark(r['added_at']))
    if r.get('moved'):
        out.append(moved_mark(r['moved']))
    for who, m in r.get('moved_by') or []:
        out.append(moved_mark(m, who))
    return ''.join(out)


def edition_times(d):
    """(the first edition's time, the updates' edition records) for an issue: the first
    edition from 'editions', else the run's saved clock (inputs.now), else 'generated'
    for an issue saved before 2026-11-02."""
    eds = d.get('editions') or []
    first = (eds[0].get('at') if eds else None) or (d.get('inputs') or {}).get('now') or d.get('generated')
    return first, [x for x in eds[1:] if x.get('kind') == 'update' and x.get('at')]


def counted(n, one, many):
    return '%d %s' % (n, one if n == 1 else many)


def card_gained(c):
    """{update time: how many headlines and posts the card gained then}, for the card head's
    '+2 added 5:02 PM ET' marks: rows stamped by an update other than the one that opened
    the card."""
    gained = {}
    for r in c['items'] + list(c.get('social') or []):
        if r.get('added_at') and r['added_at'] != c.get('added_at'):
            gained[r['added_at']] = gained.get(r['added_at'], 0) + 1
    return gained


def edition_line(d):
    """The line under the date (A5): 'First edition 9:00 AM ET. Updated 5:02 PM ET: 7 items
    added, 2 new stories, 3 cards gained items, 1 moved.', one sentence per update. '' when
    the issue has no time to give. The cards are those whose head shows that update's
    '+N added' mark, counted from the page's cards (the analyst's call, 2026-11-23, after
    the UI review found the saved 'cards_changed', the cards whose summary offer changed,
    did not match the marks); the saved count stays in the run log."""
    first, ups = edition_times(d)
    cards = [c for ln in d.get('lanes') or [] for c in ln.get('cards') or []]
    try:
        parts = ['First edition %s.' % page_clock(first)] if first else []
        for u in ups:
            n = sum(1 for c in cards if u['at'] in card_gained(c))
            parts.append('Updated %s: %s, %s, %s, %d moved.' % (
                page_clock(u['at']), counted(u.get('added', 0), 'item added', 'items added'),
                counted(u.get('new_stories', 0), 'new story', 'new stories'),
                counted(n, 'card gained items', 'cards gained items'), u.get('moved', 0)))
    except (TypeError, ValueError):
        return ''
    return ' '.join(parts)


def edition_footer(d):
    """The footer's times (A6), in place of 'Generated ... UTC': 'First edition 9:00 AM ET.
    Updated 5:02 PM ET.' An issue whose time cannot be read keeps the old words."""
    first, ups = edition_times(d)
    try:
        text = 'First edition %s.' % page_clock(first)
        if ups:
            text += ' Updated %s.' % and_words([page_clock(u['at']) for u in ups])
    except (TypeError, ValueError, AttributeError):
        return 'Generated %s.' % (d.get('generated') or 'at an unknown time')
    return text


def safe_href(u):
    """The link if it is http or https, else None. A feed can carry javascript: links."""
    try:
        p = urlparse((u or '').strip())
    except ValueError:
        return None
    return u.strip() if p.scheme in ('http', 'https') and p.netloc else None


def link(text, u, cls=''):
    h = safe_href(u)
    c = ' class="%s"' % cls if cls else ''
    return '<a%s href="%s">%s</a>' % (c, e(h), e(text)) if h else '<span%s>%s</span>' % (c, e(text))


# Marks the lane in view, in the contents list and the lane pills: the last lane whose
# top has passed a quarter of the way down the window, or, scrolled to the bottom, the
# last lane on screen, since a short last lane never reaches that line. A fixed
# string, never feed text.
LANE_SCRIPT = """(function(){
var lanes=[].slice.call(document.querySelectorAll('section.lane')),
links=[].slice.call(document.querySelectorAll('a[data-lane]')),cur=null,queued=false;
if(!lanes.length)return;
function mark(){queued=false;var end=innerHeight+scrollY>=document.documentElement.scrollHeight-2,
y=end?innerHeight:innerHeight/4,id=lanes[0].id;
lanes.forEach(function(s){if(s.getBoundingClientRect().top<=y)id=s.id;});
if(id===cur)return;cur=id;
links.forEach(function(a){if(a.getAttribute('data-lane')===id)a.setAttribute('aria-current','location');
else a.removeAttribute('aria-current');});}
addEventListener('scroll',function(){if(!queued){queued=true;requestAnimationFrame(mark);}},{passive:true});
addEventListener('resize',mark);mark();})();"""


# Social posts show two lines of text (three in the side column) with a 'more' button
# at the head of the line under the text, but only where the text runs longer, which
# only the browser can measure. Posts in a
# folded list are measured when it opens. Without the script every post shows in full.
# Reads no feed text: it measures boxes and flips one class.
POSTS_SCRIPT = """(function(){
function fit(root){[].slice.call(root.querySelectorAll('ul.posts blockquote')).forEach(function(t){
if(t.getAttribute('data-fit')||!t.offsetHeight||t.closest('details:not([open])'))return;t.setAttribute('data-fit','1');t.classList.add('clamp');
if(t.scrollHeight<=t.clientHeight+1){t.classList.remove('clamp');return;}
var b=document.createElement('button');b.type='button';b.className='pmore';b.textContent='more';
b.setAttribute('aria-expanded','false');
b.addEventListener('click',function(){var shut=t.classList.toggle('clamp');b.textContent=shut?'more':'less';
b.setAttribute('aria-expanded',shut?'false':'true');});var n=t.nextElementSibling;
if(n&&n.className==='ptail')n.insertBefore(b,n.firstChild);else t.parentNode.insertBefore(b,t.nextSibling);});}
function all(){fit(document);}
if(document.fonts&&document.fonts.ready)document.fonts.ready.then(all);else all();
[].slice.call(document.querySelectorAll('details')).forEach(function(d){
d.addEventListener('toggle',function(){if(d.open)fit(d);});});})();"""


# The public render's 'How this was sorted' toggle (PUBLIC). Its open state shows by the
# marker's shape, a right-pointing triangle closed and a down-pointing one open, never by
# color alone (the analyst is red-green color blind).
PUBLIC_CSS = """
details.sorted>summary{list-style:none;width:fit-content;font-size:13px;font-weight:600;color:var(--link);
padding-top:2px}
details.sorted>summary:focus-visible{outline-offset:2px}
ul.rows details.sorted>summary{font-weight:500}
details.sorted>summary::-webkit-details-marker{display:none}
details.sorted>summary::before{content:"\\25B8\\00A0";content:"\\25B8\\00A0" / "";display:inline-block;
width:1.2em;font-size:1.2em}
details.sorted[open]>summary::before{content:"\\25BE\\00A0";content:"\\25BE\\00A0" / ""}
details.sorted>.why,details.sorted>.sorted-notes{margin-top:6px}
.sorted-notes{display:flex;flex-wrap:wrap;gap:4px}
ul.why.sorted-heads{gap:6px}
ul.sorted-heads li .on-head{color:var(--muted)}
ul.sorted-heads .note{display:inline-block;max-width:100%}
.row-why{font-size:13px;color:var(--muted)}
.ai .ai-review{margin:0;font-size:12px;color:var(--muted)}
"""


def page(title, body, desc='', script='', css=''):
    """css: rules a page needs beyond the issue pages' own, such as the report pages'
    (reportpages.py); the private layer's are added whenever it is on, and the public
    render's toggle style whenever PUBLIC is on."""
    css = css + (PUBLIC_CSS if PUBLIC else '')
    return ('<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
            '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
            '<title>%s</title>\n%s<link rel="stylesheet" href="%s">\n<style>%s</style>\n</head>\n<body>\n%s\n%s'
            '</body>\n</html>\n' % (e(title), '<meta name="description" content="%s">\n' % e(desc) if desc else '',
                                    e(FONTS), CSS + css + (LOCAL.css if LOCAL else ''), body,
                                    '<script>%s</script>\n' % script if script else ''))


@lru_cache(maxsize=None)
def mascot():
    """The masthead image as an <img> with a data URI, or '' when SHOW_MASCOT is off or the
    file is missing, so a checkout without it still renders. Decorative: the h1 beside it
    names the page."""
    if not SHOW_MASCOT:
        return ''
    try:
        with open(MASCOT, 'rb') as f:
            data = base64.b64encode(f.read()).decode('ascii')
    except OSError:
        return ''
    return '<img class="mascot" src="data:image/webp;base64,%s" alt="" width="112" height="112">' % data


def day_nav(nav):
    """The week's seven date boxes, Sunday first, beside the Daily and Weekly tabs, so any
    day's issue opens from any page of its week (the analyst, 2026-11-02). nav: {'dates':
    the seven dates, 'have': dates with an issue, 'current': this page's date or None,
    'prev'/'next': the neighbouring weeks' page names, or None when they hold no issue,
    'newest': the newest issue's date}. A day with no issue is a dashed box, not a link,
    and a day after the newest issue a dotted one."""
    def box(dt):
        d = datetime.strptime(dt, '%Y-%m-%d')
        inner = '<span class="dl" aria-hidden="true">%s</span>%d' % ('SMTWTFS'[(d.weekday() + 1) % 7], d.day)
        label = d.strftime('%a %b ') + str(d.day)
        if dt in nav['have']:
            return '<a class="dbox" href="%s.html" title="%s"%s>%s</a>' % (
                e(dt), e(label), ' aria-current="page"' if dt == nav.get('current') else '', inner)
        if dt > nav.get('newest', dt):
            return '<span class="dbox off later" title="%s: still to come">%s</span>' % (e(label), inner)
        return '<span class="dbox off" title="%s: no issue">%s</span>' % (e(label), inner)

    def week(name, glyph, label):
        if name:
            return '<a class="wk" href="%s" aria-label="%s" title="%s">%s</a>' % (e(name), label, label, glyph)
        return '<span class="wk off" aria-hidden="true">%s</span>' % glyph
    return '<nav class="days" aria-label="Days this week">%s%s%s</nav>' % (
        week(nav.get('prev'), '&#x2039;', 'Previous week'), ''.join(box(dt) for dt in nav['dates']),
        week(nav.get('next'), '&#x203A;', 'Next week'))


def header(kicker, dek, current, daily_href, weekly_href, days=None, edition=''):
    """edition: the line under the date on the daily and Left out pages (edition_line)."""
    def tab(label, href, on):
        if on:
            return '<span aria-current="page">%s</span>' % label
        if href:
            return '<a href="%s">%s</a>' % (e(href), label)
        return ''
    nav = '<nav class="switch" aria-label="Issue type">%s%s</nav>' % (
        tab('Daily', daily_href, current == 'daily'), tab('Weekly', weekly_href, current == 'weekly'))
    if LOCAL:
        nav = '<div class="topright">%s%s</div>' % (nav, LOCAL.desk_link(current))
    if days:
        nav = '<div class="navs">%s%s</div>' % (nav, day_nav(days))
    ed = '<p class="edition mono">%s</p>' % e(edition) if edition else ''
    return ('<header class="top"><div class="wrap"><div class="brand">%s'
            '<div><p class="kicker mono">%s</p><h1 class="display">%s</h1><p class="dek">%s</p>%s</div></div>'
            '%s</div></header>' % (mascot(), e(kicker), e(TITLE), e(dek), ed, nav))


SORTED_LABEL = 'How this was sorted'
# The openings of a card's lane attribution lines (digest.lane_evidence, and the KEV
# line), which a public card keeps in view: they say who reported what, the evidence
# behind the README's 'Claims are attributed'. Every other card line, such as how a
# story was linked or grouped, and any line no rule here knows, folds (spec T1, T2).
# Each opening digest.lane_evidence can write must be here (test_public_mode.py drives
# every branch of it), plus the first-post line, which says a researcher posted before
# any outlet. "Listed in CISA's KEV" is only on issues saved before KEV stopped being a
# card reason (2026-11-01).
ATTRIBUTION = ('Reported as exploited by ', 'Reported as exploited earlier by ',
               'Reported as a supply chain attack earlier by ', 'Supply chain attack reported by ',
               'Scanning or probing reported by ', 'Exploitation reported by ', 'Covered as research by ',
               'Includes a correction or retraction', "Listed in CISA's KEV", 'First posted ')


def is_attribution(line):
    """A lane attribution line, also when a merged row's note leads it with the names of
    the stories it is true of ('PHP Core: Reported as exploited earlier by ...')."""
    return line.startswith(ATTRIBUTION) or any(': ' + a in line for a in ATTRIBUTION)


def split_notes(lines):
    """(in view, folded) for a public card's evidence and learned lines, each in order."""
    return [x for x in lines if is_attribution(x)], [x for x in lines if not is_attribution(x)]


def sorted_toggle(inner):
    """The public render's 'How this was sorted' toggle, closed when the page opens."""
    return '<details class="sorted"><summary>%s</summary>%s</details>' % (SORTED_LABEL, inner)


def row_notes(r, notes=None, sep=''):
    """A row's notes as note spans. The public render puts a space between them, so a
    screen reader and a copy keep them apart; the private pages print them as before."""
    return sep.join('<span class="note">%s</span>' % nw_ids(n) for n in (r.get('notes', []) if notes is None
                                                                          else notes))


def sorted_heads(items):
    """A public card's headline notes for its toggle: one line per headline that has
    notes, led by its outlet and title so each note stays with its headline. Empty when
    no headline has a note."""
    lis = ['<li><span class="on-head">%s, %s:</span> %s</li>' % (e(r['source']), e(r['title']),
                                                                  row_notes(r, sep=' '))
           for r in items if r.get('notes')]
    return '<ul class="why sorted-heads">%s</ul>' % ''.join(lis) if lis else ''


def row(r, story_anchor=False, fold_notes=False, show_notes=True):
    """One headline row. fold_notes: the row's notes go behind its own 'How this was
    sorted' toggle (a public page's single items and roll-ups), except its lane
    attribution lines, which stay in view as plain muted text, as on a card.
    show_notes=False leaves the notes off, for a public card, whose toggle holds every
    headline's notes (sorted_heads)."""
    sid = ' id="%s"' % e(r['story']) if story_anchor and r.get('story') else ''
    # a row merged from several one-item stories (merged_rows) stays a jump target for
    # each of them: the weekly day squares, the Investigate today and KEV panels, report
    # pages and the desk link to '#<story id>'
    more = ''.join('<span class="row-anchor" id="%s"></span>' % e(x)
                   for x in r.get('stories', [])[1:]) if story_anchor and sid else ''
    if not show_notes:
        notes = ''
    elif fold_notes:
        shown, folded = split_notes(r.get('notes', []))
        notes = ''.join('<span class="row-why">%s</span>' % nw_ids(n) for n in shown) + (
            sorted_toggle('<span class="sorted-notes">%s</span>' % row_notes(r, folded, ' ')) if folded else '')
    else:
        notes = row_notes(r)
    # a merged row whose stories differ in KEV or coverage date has one meta line per
    # story (merge_group); every other row has one
    metas = r.get('metas') or ([r['meta']] if r.get('meta') else [])
    meta = ''.join('<span class="meta mono">%s</span>' % nw_ids(m) for m in metas)
    return ('<li%s><span class="src">%s<strong>%s</strong><br>%s</span>'
            '<span class="head">%s%s%s%s</span></li>' % (sid, more, source_html(r['source']), e(r['date']),
                                                       link(r['title'], r['link']), row_marks(r), notes, meta))


def nw_ids(text):
    """Escaped text with each CVE id kept on one line: in a 12px note or meta line the
    browser broke 'CVE-' from '2026-97727' at the hyphen (the Nov 17 ONLYOFFICE row)."""
    return CVE_ID.sub(lambda m: '<span class="nw">%s</span>' % m.group(0), e(text))


ALSO = 'Also in '
# the endings of digest.entry_notes's notes on where an id was read, and the openings of
# its other notes on how an item joined a story; when a merged row's every id was read
# the same way, the note says so in place of the list
JOIN_NOTES = (' in the summary', ' from the article text')
EVERY_ID = {' in the summary': ' read from the summary', ' from the article text': ' read from the article text'}
JOINED_BY = ('Matched on ', 'Loosely matched on ')


def and_words(xs):
    xs = list(xs)
    return xs[0] if len(xs) == 1 else '%s and %s' % (', '.join(xs[:-1]), xs[-1])


def merged_rows(rows):
    """A lane's single items with one row per article, for the daily page. An article
    naming several CVEs and no name opens a one-item story per id (stories never merge,
    and an item two saved stories claim sits in both), and each story was a row, so the
    same headline showed once per id: Rapid7's ONLYOFFICE post (Nov 16, five CVEs) took
    five rows under Research on the Nov 17 page, and The Hacker News's 'CISA Warns of
    Active Exploitation of OpenSSH, GPUStack, FreeSWITCH, and IBM Flaws' three on Nov 11
    (the Gemini read of 2026-11-18). The weekly page has merged them since that day
    (one_row_per_article).

    Only rows that stand for a story and share a source and a link merge, and only within
    the list given: a row with no link is its own article, another feed's copy of the
    article keeps its own row and source, and the same article in two lanes, or in a lane
    and its Supply chain group, stays a row in each, since that is a lane decision. The
    saved issue keeps a row per story; this changes only what the page prints. The merged
    row keeps the first row's place and fields, plus:

    - stories: every story id it stands for, each still an anchor on the page (row);
    - ids: every id, in order;
    - meta: the shared 'In coverage since' and 'KEV' words once, then every id, when the
      stories share them; else metas, each story's own meta as a line of its own, so a
      KEV or a coverage date is never read onto an id that lacks it (the UI review of
      2026-11-19: joined by '; ' in 12px type, 'KEV' read as heading both ids);
    - kev: the first row's only when every story is KEV-listed, else none;
    - notes: 'One row for N stories', naming them with their ids unless every name is one
      of its ids; 'X in the summary' and 'X from the article text' for its ids as one
      note each, or 'Each CVE id read from the summary' when that is all of them (a lane
      note can end with the same words and stays as it is); 'Also in' kept only for a
      story outside the row (a card); every other note once, after the names of the
      stories it belongs to when not every story has it (a lane reason such as
      'Reported as exploited earlier by ...', or 'First posted on X by ...')."""
    out, by_article = [], {}
    for r in rows:
        if not r.get('story') or 'ids' not in r or not r.get('link'):
            out.append(r)
            continue
        group = by_article.get((r['source'], r['link']))
        if group is None:
            by_article[(r['source'], r['link'])] = group = []
            out.append(group)
        group.append(r)
    return [x if isinstance(x, dict) else x[0] if len(x) == 1 else merge_group(x) for x in out]


def merge_group(rows):
    """One row for rows that share an article (merged_rows)."""
    names = [r.get('name') or r['story'] for r in rows]
    ids = []
    for r in rows:
        ids += [i for i in r['ids'] if i not in ids]
    all_cve = all(CVE_ID.fullmatch(i) for i in ids)
    # each saved meta is '[In coverage since X · ][KEV · ]<ids>' (digest.issue_data); the
    # part before the ids is the story's own, so it is compared, never parsed
    heads = []
    for r in rows:
        tail = ' · '.join(r['ids']) or NO_ID_ITEM
        meta = r.get('meta') or ''
        heads.append(meta[:-len(tail)] if meta.endswith(tail) else None)
    metas = []
    if None not in heads and len(set(heads)) == 1:
        meta = heads[0] + (' · '.join(ids) or NO_ID_ITEM)
    else:
        meta = ''
        metas = [m for m in dict.fromkeys(r.get('meta') or '' for r in rows) if m]
    shown = [n for n in names if n not in ids]
    # in digest.entry_notes's order: how each story took the item, then 'Also in', then
    # the rest (lane words, first post, second read), each kind in the order first seen;
    # owners: the names of the stories holding each of the rest
    kinds = ([], [], [])
    joined, owners = {}, {}
    for r, name in zip(rows, names):
        for n in r.get('notes') or []:
            if n.startswith(ALSO):
                if n[len(ALSO):] not in names and n not in kinds[1]:
                    kinds[1].append(n)
                continue
            # only an id's note: a lane note can end the same way ("Read as research:
            # 'Proof-of-concept' in the summary")
            end = next((x for x in JOIN_NOTES if n.endswith(x) and n[:-len(x)] in ids), None)
            if end:
                # one note per ending, in the place of the first
                if end not in joined:
                    joined[end] = []
                    kinds[0].append(end)
                if n[:-len(end)] not in joined[end]:
                    joined[end].append(n[:-len(end)])
                continue
            if n.startswith(JOINED_BY):
                if n not in kinds[0]:
                    kinds[0].append(n)
                continue
            if n not in kinds[2]:
                kinds[2].append(n)
            if name not in owners.setdefault(n, []):
                owners[n].append(name)

    def labelled(r, name):
        # a story titled by a product, with its ids, so each id stays paired with its name
        return '%s (%s)' % (name, ', '.join(r['ids'])) if r['ids'] and name not in r['ids'] else name

    def joined_note(end):
        if set(joined[end]) == set(ids):
            return ('Each CVE id' if all_cve else 'Each id') + EVERY_ID[end]
        return and_words(joined[end]) + end

    def owned(n):
        # a note one story's own reason gave, said with no name, read as true of the
        # whole row; one that already opens with its story's name needs none
        who = owners[n]
        if len(who) == len(set(names)) or (len(who) == 1 and n.startswith(who[0])):
            return n
        return '%s: %s' % (and_words(who), n)

    notes = ['One row for %d stories%s' % (len(rows), ': %s' % and_words(dict.fromkeys(
        labelled(r, n) for r, n in zip(rows, names))) if shown else ', one per CVE' if all_cve else ', one per id')]
    notes += [joined_note(n) if n in joined else n for n in kinds[0]] + kinds[1] + [owned(n) for n in kinds[2]]
    merged = dict(rows[0], stories=[r['story'] for r in rows], ids=ids, meta=meta, notes=notes)
    if metas:
        merged['metas'] = metas
    # the afternoon update's marks: the article was fetched once, so one Added mark
    # serves every story; a Moved mark or New story belongs to its own story, so when not
    # every story has the same one the row names whose it is (row_marks)
    for k in ('added_at', 'moved', 'new_story', 'moved_by', 'new_story_of'):
        merged.pop(k, None)
    added = next((r['added_at'] for r in rows if r.get('added_at')), None)
    if added:
        merged['added_at'] = added
    labels = [labelled(r, n) for r, n in zip(rows, names)]
    marks = [r.get('moved') for r in rows]
    if marks[0] and all(m == marks[0] for m in marks):
        merged['moved'] = marks[0]
    elif any(marks):
        merged['moved_by'] = [[w, m] for w, m in zip(labels, marks) if m]
    fresh = [w for r, w in zip(rows, labels) if r.get('new_story')]
    if fresh and len(fresh) == len(rows):
        merged['new_story'] = True
    elif fresh:
        merged['new_story_of'] = fresh
    # a KEV mark on the row would read onto every id; the meta lines say which are listed
    merged['kev'] = rows[0].get('kev') or '' if all(r.get('kev') for r in rows) else ''
    return merged


AI_LABEL = "AI-drafted. Each sentence names its source and was checked against that source's text."


def ai_summary(sm, tag='div', bullets=False, stories=None, dated=False):
    """The cited AI summary block. The sentences are model output, so escaped like feed
    text, and each source link goes through safe_href. bullets: one sentence a bullet,
    for the week in brief, whose sentences are one story each; each bullet leads with its
    story's title in bold (saved with the sentence as 'story'), so the reader sees which
    story it is without matching the sentence to a card. stories: {title: (anchor on
    this page, source count)}, so the title links to the story's card and says its
    coverage (the brief took over So hot right now's list on 2026-11-02)."""
    cited = ['%s <span class="cite">(%s)</span>' % (
        e(s['text']), link('%s, %s' % (s['source'], s['date']) if s.get('date') else s['source'], s['link']))
        for s in sm['sentences']]
    sentences = ' '.join(cited)
    if bullets:
        def lead(title):
            anchor, n = (stories or {}).get(title, (None, None))
            name = '<a href="#%s">%s</a>' % (e(anchor), e(title)) if anchor else e(title)
            return '<strong>%s</strong>%s:' % (name, ' (%d sources)' % n if n else '')
        cited = [('%s %s' % (lead(s['story']), c)) if s.get('story') else c
                 for s, c in zip(sm['sentences'], cited)]
    dropped = ''
    if sm.get('dropped'):
        # 'automatic' and 'AI review' tell the two lines apart, which looked the same (the
        # export UI review, 2026-12-01; wording the analyst's choice)
        dropped = '<p class="ai-drop">%d drafted sentence%s failed the automatic source check and %s left out.</p>' % (
            sm['dropped'], '' if sm['dropped'] == 1 else 's', 'was' if sm['dropped'] == 1 else 'were')
    # sentences the public render's review removed (spec A2), on their own line so the
    # code check's count stays as it was; the private pages never print it
    n = sm.get('review_removed') if PUBLIC else 0
    if n:
        dropped += '<p class="ai-review">%s removed after an AI review against %s.</p>' % (
            '1 drafted sentence was' if n == 1 else '%d drafted sentences were' % n,
            'its source' if n == 1 else 'their sources')
    if not sentences and not dropped:
        return ''
    text = ('<ul class="ai-text">%s</ul>' % ''.join('<li>%s</li>' % c for c in cited) if bullets else
            '<p class="ai-text">%s</p>' % sentences) if cited else ''
    return '<%s class="ai"><p class="ai-label">%s%s</p>%s%s</%s>' % (tag, e(AI_LABEL), drafted_label(sm, dated), text,
                                                                    dropped, tag)


def drafted_label(sm, dated=False):
    """When a summary or brief was drafted, on a day an afternoon update changed (C1, Q7):
    'Drafted 5:02 PM ET.' for one drafted at the update ('at'), 'Drafted 9:00 AM ET, before
    the 2 items added at 5:02 PM ET.' for an earlier one kept after its redraft failed
    ('before'), which is set apart in the text color since it says the summary misses
    items (UI review of PR 3, finding 4). A first edition's summary has neither and says
    nothing more. dated: the week in brief, on a page covering seven days, also names the
    day ('Drafted 5:02 PM ET on Nov 18.')."""
    def on(when):
        if not dated:
            return ''
        try:
            t = eastern(utc_time(when))
        except KeyError:
            t = utc_time(when)
        return ' on %s %d' % (t.strftime('%b'), t.day)
    try:
        b = sm.get('before')
        if b and b.get('drafted') and b.get('at'):
            text = 'Drafted %s%s, before the %s added at %s.' % (
                page_clock(b['drafted']), on(b['drafted']), counted(b.get('added', 0), 'item', 'items'),
                page_clock(b['at']))
            cls = 'ai-when stale'
        elif sm.get('at'):
            text = 'Drafted %s%s.' % (page_clock(sm['at']), on(sm['at']))
            cls = 'ai-when'
        else:
            return ''
    except (KeyError, TypeError, ValueError, AttributeError):
        return ''
    return ' <span class="%s">%s</span>' % (cls, e(text))


# three of a card's posts and three in the side panel, the rest folded (2026-11-02,
# when the boxes became rows: four boxes made a card twice its headlines' height)
SHOW_POSTS = 3
SHOW_PANEL_POSTS = 3
# No UNVERIFIED tag on posts since 2026-11-02 (the analyst: no source here is verified, so
# tagging only posts implied the rest were). Checking a claim is a report's job.
POSTS_NOTE = 'Social posts. Each is shown as written, beside the others, and never reconciled.'
# Say what the page holds, not more: 'No CVE yet' read as a claim that no CVE exists,
# and 'One-source stories' headed rows from several outlets about one incident.
NO_ID_STORY = 'No CVE id in coverage'
NO_ID_ITEM = 'No CVE id in this item'
SINGLES = 'Single items'
BRIEF_NOTE = 'The stories with the most sources this week: chosen by coverage, not priority.'


# Each social platform's mark, shown beside a post's author in place of the platform
# word. Path data from Simple Icons 16.36.0 (CC0); the marks belong to Bluesky,
# Mastodon and X. Colors are each brand's; Mastodon's keeps at least 3:1 on every page
# surface, while Bluesky's #1185FE measures 2.5 to 3:1 on the light theme's surfaces
# (the UI review, 2026-12-02), left as it is since the author's name and the Sources
# row also carry the platform. X's brand color is black, so its mark takes the text
# color and reads in both. Fixed strings, never feed text. 'website' (a feed read from
# its owner's own site, Dark Web Informer's since 2026-12-02) is no brand: a plain globe
# drawn for this page in the text color, a ring, a meridian ring and an equator bar,
# each ring's outer edge wound one way and its inner edge the other, so the default fill
# rule draws rings and a bar. The bar is 2.5 units tall so it fills a whole pixel row at
# the page's 14 px size on a standard-density screen (the UI review that day).
PLATFORMS = {
    'website': ('currentColor',
                'M12 1a11 11 0 1 0 0 22a11 11 0 1 0 0-22zM12 3a9 9 0 1 1 0 18a9 9 0 1 1 0-18z'
                'M12 1a5 11 0 1 0 0 22a5 11 0 1 0 0-22zM12 3a3 9 0 1 1 0 18a3 9 0 1 1 0-18z'
                'M3 10.75v2.5h18v-2.5z'),
    'X': ('currentColor',
          'M18.901 1.153h3.68l-8.04 9.19L24 22.846h-7.406l-5.8-7.584-6.638 7.584H.474l8.6-9.83L0 1.154h7.594'
          'l5.243 6.932ZM17.61 20.644h2.039L6.486 3.24H4.298Z'),
    'Bluesky': ('#1185FE',
                'M5.202 2.857C7.954 4.922 10.913 9.11 12 11.358c1.087-2.247 4.046-6.436 6.798-8.501C20.783 1.366 '
                '24 .213 24 3.883c0 .732-.42 6.156-.667 7.037-.856 3.061-3.978 3.842-6.755 3.37 4.854.826 6.089 '
                '3.562 3.422 6.299-5.065 5.196-7.28-1.304-7.847-2.97-.104-.305-.152-.448-.153-.327 0-.121-.05.022'
                '-.153.327-.568 1.666-2.782 8.166-7.847 2.97-2.667-2.737-1.432-5.473 3.422-6.3-2.777.473-5.899-.308'
                '-6.755-3.369C.42 10.04 0 4.615 0 3.883c0-3.67 3.217-2.517 5.202-1.026'),
    'Mastodon': ('#6364FF',
                 'M23.268 5.313c-.35-2.578-2.617-4.61-5.304-5.004C17.51.242 15.792 0 11.813 0h-.03c-3.98 0-4.835.242'
                 '-5.288.309C3.882.692 1.496 2.518.917 5.127.64 6.412.61 7.837.661 9.143c.074 1.874.088 3.745.26 '
                 '5.611.118 1.24.325 2.47.62 3.68.55 2.237 2.777 4.098 4.96 4.857 2.336.792 4.849.923 7.256.38.265'
                 '-.061.527-.132.786-.213.585-.184 1.27-.39 1.774-.753a.057.057 0 0 0 .023-.043v-1.809a.052.052 0 0 '
                 '0-.02-.041.053.053 0 0 0-.046-.01 20.282 20.282 0 0 1-4.709.545c-2.73 0-3.463-1.284-3.674-1.818a5'
                 '.593 5.593 0 0 1-.319-1.433.053.053 0 0 1 .066-.054c1.517.363 3.072.546 4.632.546.376 0 .75 0 1.125'
                 '-.01 1.57-.044 3.224-.124 4.768-.422.038-.008.077-.015.11-.024 2.435-.464 4.753-1.92 4.989-5.604.008'
                 '-.145.03-1.52.03-1.67.002-.512.167-3.63-.024-5.545zm-3.748 9.195h-2.561V8.29c0-1.309-.55-1.976-1.67'
                 '-1.976-1.23 0-1.846.79-1.846 2.35v3.403h-2.546V8.663c0-1.56-.617-2.35-1.848-2.35-1.112 0-1.668.668'
                 '-1.67 1.977v6.218H4.822V8.102c0-1.31.337-2.35 1.011-3.12.696-.77 1.608-1.164 2.74-1.164 1.311 0 '
                 '2.302.5 2.962 1.498l.638 1.06.638-1.06c.66-.999 1.65-1.498 2.96-1.498 1.13 0 2.043.395 2.74 1.164'
                 '.675.77 1.012 1.81 1.012 3.12z'),
}


def source_html(source):
    """A source's name for the page. A social feed is named 'Author, Platform' in
    feeds.json; its platform word becomes the platform's mark, which names the platform
    to screen readers and on hover. Any other name is plain escaped text. The <title>
    alone names the mark: an aria-label of the same word beside it made the word the
    mark's description too, so a screen reader could say it twice (the social feeds UI
    review, 2026-12-02)."""
    name, _, plat = (source or '').rpartition(', ')
    if not name or plat not in PLATFORMS:
        return e(source)
    color, d = PLATFORMS[plat]
    return ('<svg class="plat" viewBox="0 0 24 24" role="img" fill="%s"><title>%s</title>'
            '<path d="%s"/></svg>%s' % (color, plat, d, e(name)))


# a comma ends an address when a space or another address follows it
URL_RE = re.compile(r'https?://(?:[^\s<>"\',]|,(?!\s|https?://))+')


def post_text(text, links=True):
    """A post's text, escaped, with each web address in it a link that shows only its
    site ('hunt.io/…'): bare addresses made some posts three times as tall as their words
    (2026-11-02). The link opens the full address, which is also its hover text. An
    address that is not http or https stays plain text.

    The label is the host name alone, never the part before an '@': in
    'https://paypal.com@evil.example/' the site is evil.example. Trailing punctuation is
    the sentence's, except a closing bracket the address opened itself, as in a Wikipedia
    'Foo_(bar)' link.

    links=False leaves every address as plain text: an X post only one Nitter instance
    served (see post), which that instance alone could have made up."""
    if not links:
        return e(text)
    out, at = [], 0
    for m in URL_RE.finditer(text):
        u = m.group(0)
        while u and u[-1] in '.,;:!?)]':
            if u[-1] == ')' and u.count('(') >= u.count(')'):
                break
            if u[-1] == ']' and u.count('[') >= u.count(']'):
                break
            u = u[:-1]
        out.append(e(text[at:m.start()]))
        h = safe_href(u)
        pr = urlparse(h) if h else None
        host = (pr.hostname or '') if pr else ''
        if host:
            host = host[4:] if host.startswith('www.') else host
            try:
                host += ':%d' % pr.port if pr.port else ''
            except ValueError:  # a port that is not a number
                pass
            label = host + ('/…' if pr.path.strip('/') or pr.query or pr.fragment else '')
            out.append('<a href="%s" title="%s">%s</a>' % (e(h), e(h), e(label)))
        else:
            out.append(e(u))
        at = m.start() + len(u)
    out.append(e(text[at:]))
    return ''.join(out)


def post(p):
    """One social post as a row, like a headline row: the author with the platform's
    mark and the date, then the text, cut to two lines with a 'more' button on pages
    whose script runs (POSTS_SCRIPT). The text is the author's, escaped like any feed
    text. 'on' names the stories it sits beside when it is not on their card; an anchor
    is one of our own story ids. Dashed boxes until 2026-11-02, when the analyst found
    they took too much room. A linked 'On' label is underlined, so it differs from an
    unlinked one by shape as well as color (UI review, 2026-11-17)."""
    on = ''
    if p.get('on'):
        # an AI-matched post names an article headline, quoted so it does not read as a
        # story name (the posts trial, UI review 2026-11-17)
        on = '<span class="on">On %s</span>' % ', '.join(
            '<a href="#%s">%s</a>' % (e(a), e(t)) if a else
            "'%s'" % e(t) if p.get('ai_match') else e(t) for t, a in p['on'])
    h = safe_href(p['link'])
    open_link = '<a class="meta" href="%s">Open the post</a>' % e(h) if h else ''
    # why the post's words put its story in the lane (since 2026-11-01 a post counts)
    notes = ''.join('<span class="note">%s</span>' % e(n) for n in p.get('notes', []))
    # an X post quoting another shows the quoted author and a link, never the quoted words
    q = p.get('quoting') or {}
    qh = safe_href(q.get('link', ''))
    if q.get('handle'):
        on = ('<span class="on">Quoting %s</span>' % (
            '<a href="%s">@%s</a>' % (e(qh), e(q['handle'])) if qh else '@%s' % e(q['handle']))) + on
    marks = row_marks(p)
    tail = ('<div class="ptail">%s%s%s%s</div>' % (marks, notes, on, open_link)
            if marks or notes or on or open_link else '')
    # an X post read through a Nitter mirror keeps its addresses as links only when a
    # second instance served the same post ('agreed'): one rogue instance could put a
    # malware link under a trusted account's name (the security review, 2026-12-02). A
    # row saved before 'agreed' was carried counts as unchecked.
    links = not p.get('mirror') or bool(p.get('agreed'))
    return ('<li class="post"><div class="src"><strong>%s</strong><br>%s</div>'
            '<div class="head"><blockquote>%s</blockquote>%s</div></li>' % (
                source_html(p['source']), e(p['date']), post_text(p['text'], links), tail))


def posts_block(ps, show):
    out = '<ul class="posts">%s</ul>' % ''.join(post(p) for p in ps[:show])
    rest = ps[show:]
    if rest:
        out += '<details><summary>%d more post%s</summary><ul class="posts">%s</ul></details>' % (
            len(rest), '' if len(rest) == 1 else 's', ''.join(post(p) for p in rest))
    return out


def group_chip(key, name):
    """A lane group's tag (Supply chain): a solid fill in the group's color with the page
    color for text, bold like the KEV chip, so it stands out among the outlined id chips
    (the user, 2026-11-01: the tinted tag was too faint, in dark mode most of all)."""
    k = key if key in LANE_COLORS else 'new'
    return ('<span class="chip tag mono" style="background:var(--%s);color:var(--panel);border-color:var(--%s)">'
            '%s</span>' % (k, k, e(name)))


def id_chips(kev, ids, group=None):
    """A story's KEV chip, its group's tag if the page shows one, and its id chips: one
    helper for the daily card and the weekly card so the two show them the same way.
    group: (lane key, name) or None. kev is the saved 'KEV, added Oct 26'; the chip says
    only 'KEV' (the analyst's call, 2026-11-01) and keeps the date for hover. The KEV
    panel beside the stories lists every entry with its date. The chip of a CVE
    with a report (published, or with the private layer on) is a solid teal link to it
    ending in a Report tag (2026-11-04, replacing a separate Report chip)."""
    chips = ['<span class="chip kev mono" title="%s">KEV</span>' % e(
        kev.replace('KEV, added', 'Added to CISA KEV', 1))] if kev else []
    if group:
        chips.append(group_chip(*group))
    reps = reports()
    return chips + ([report_chip(i, reps) or '<span class="chip mono">%s</span>' % e(i) for i in ids] or [
        '<span class="chip mono">%s</span>' % NO_ID_STORY])


GRADE_CLASS = {'Confirmed': 'g-confirmed', 'Reported': 'g-reported', 'Suspected': 'g-suspected',
               'No Known': 'g-no-known'}
# a rating line's grade word and what follows it: 'Confirmed', 'Reported, two vendors'
GRADE_LEAD = re.compile(r'^(Confirmed|Reported|Suspected|No Known)\b\s*[;,]?\s*(.*)$', re.S)


def grade_chip(grade):
    """The rating word as a chip colored by its grade (the analyst, 2026-11-10): Confirmed
    solid in the exploited lane's color, Reported a lighter solid orange with dark text
    (2026-11-12: the analyst, who is partly color blind, could not tell the old pale
    Reported tint from Suspected; --rep-* tokens, a dimmer, softer orange in the dark
    theme so it never reads stronger than Confirmed), Suspected in the probing lane's,
    No Known plain gray; any other text, such as 'not read', keeps the plain chip. One
    helper for every page that shows an Exploitation Status, the desk, the daily and weekly
    cards, the Recent reports panel, the report pages and the reports index (2026-11-12)."""
    g = (grade or '').strip()
    cls = GRADE_CLASS.get(g)
    return '<span class="gw%s">%s</span>' % (' ' + cls if cls else '', e(g))


# the Zero-Day bullet's value as the report skill writes it since 2026-11-12: 'No', or
# 'Yes, exploited from Aug. 28, 2026, before its fix on Sept. 8, 2026'
ZERO_DAY = re.compile(r'^(Yes|No)\b\s*,?\s*(.*)$', re.S)


def status_chip(status):
    """An Exploitation Status as the pages show it: the grade word chipped, and any text
    after it ('Reported, two vendors') beside the chip in muted text. Text that does not
    open on a grade, such as 'not stated' or 'not read', is muted text, not a chip, so it
    never reads as a fifth grade (UI review, 2026-11-12). The zero-day answer is not part
    of it: since 2026-11-12 the report writes it as a Zero-Day bullet of its own, which
    zero_day shows (the analyst had not seen that 'not a zero-day' was part of the status,
    and it looked off beside the chip)."""
    s = (status or '').strip()
    m = GRADE_LEAD.match(s)
    if not m:
        return '<span class="meta">%s</span>' % e(s)
    rest = m.group(2).strip()
    return grade_chip(m.group(1)) + (' <span class="by">%s</span>' % e(rest) if rest else '')


def zero_day(value, full=False):
    """The Zero-Day field from the report's Zero-Day bullet: Yes in bold, No muted, so the
    two differ by weight and lightness, not hue; '' when the report gives none, which is
    not the same as No. full adds a Yes's dates (the report pages); the cards, panel and
    index show Yes or No alone and leave the dates to the report."""
    m = ZERO_DAY.match((value or '').strip())
    if not m:
        return ''
    if m.group(1) == 'No':
        return '<span class="zd">No</span>'
    when = m.group(2).strip()
    return '<span class="zd"><span class="zy">Yes</span>%s</span>' % (', ' + e(when) if full and when else '')


def zero_day_pair(value):
    """'ZERO-DAY No' as one unbroken piece for a row that already carries the grade chip
    (the Recent reports panel, the desk's rows); '' with no zero-day answer."""
    zd = zero_day(value)
    return ' <span class="zdp"><span class="zk">Zero-Day</span> %s</span>' % zd if zd else ''


def reports():
    """{CVE: report} the pages link: the reports published to GitHub, each linking its own
    report page in Bugatu (reportpages.py), and with the private layer on (LOCAL) the
    analyst's unpublished ones too, which link the report pages on this computer. A
    published report always links its Bugatu page, never the desk copy."""
    out = dict(LOCAL.local_reports()) if LOCAL else {}
    out.update(PUBLISHED)
    return out


def safe_day(date):
    """'2026-10-31' as 'Oct 31'; anything else as it is, or 'undated'."""
    try:
        return day_short(date)
    except (TypeError, ValueError):
        return date or 'undated'


def report_chip(cve, reps):
    """A CVE id chip that is the link to its report: solid teal, ending in a Report tag
    (the analyst, 2026-11-04: the separate white Report chip blended in with the tags
    and repeated the CVE id). None when the CVE has no report."""
    r = reps.get(cve)
    if not r or not r.get('href'):
        return None
    where = 'your report on %s, on this computer only' if r.get('local') else 'the report on %s'
    return ('<a class="chip mono rep-id" href="%s" title="Open %s"><span class="rid">%s</span>'
            '<span class="rtag">Report</span></a>' % (e(r['href']), e(where % cve), e(cve)))


def status_line(ids):
    """The Exploitation Status and Zero-Day of each of a card's CVEs with a report, under
    the chips, as two label and value rows: EXPLOITATION STATUS and its chip, then
    ZERO-DAY and Yes or No (the analyst, 2026-11-12: the zero-day answer is its own
    field, not muted text beside the chip, and the block takes two rows, not three; the
    report's date, which made the third, is on the report itself and in the Recent reports
    panel). A report whose line gives no zero-day answer gets the first row only. A card
    with more than one report has one row per CVE under the label, the CVE beside its chip
    and its Zero-Day, since there the chip alone does not say which id it covers."""
    reps = reports()
    have = [(cve, reps[cve]) for cve in ids or [] if cve in reps]
    if not have:
        return ''
    if len(have) == 1:
        status = have[0][1].get('status') or 'not stated'
        zd = zero_day(have[0][1].get('zero_day'))
        return ('<p class="rep-status one"><span class="rs-lbl">Exploitation Status</span><span class="rs-val">%s</span>%s</p>'
                % (status_chip(status), '<span class="rs-lbl">Zero-Day</span><span class="rs-val">%s</span>' % zd
                   if zd else ''))
    rows = ''.join('<span class="mono">%s</span><span class="rs-val">%s%s</span>' % (
        e(cve), status_chip(r.get('status') or 'not stated'), zero_day_pair(r.get('zero_day')))
        for cve, r in have)
    return '<p class="rep-status multi"><span class="rs-lbl rs-all">Exploitation Status</span>%s</p>' % rows


def report_panel(show=5, on=None):
    """'Recent reports' near the top of the side column, above the CISA KEV panel, on the
    daily and weekly pages: the newest reports first with each one's Exploitation Status
    up to its first comma and its Zero-Day beside it (2026-11-12), linking the report. A
    report not yet on GitHub (private layer only) wears the LOCAL ONLY tag. on: the page's
    date (a daily's, or a week's newest issue); when the newest report listed is dated
    after it, the intro says the list is as of that date, after this issue, since every
    page lists the reports as of its last render (the export UI review, 2026-12-01)."""
    reps = reports()
    if not reps:
        return ''
    rows = sorted(reps.items(), key=lambda kv: (kv[1].get('date') or '', kv[0]), reverse=True)
    # only well-formed dates count: an undated or free-text one (a desk report's) would
    # otherwise sort above them all and hide the line (code review, 2026-12-01)
    newest = max((r.get('date') for _, r in rows[:show]
                  if re.fullmatch(r'\d{4}-\d{2}-\d{2}', r.get('date') or '')), default='')
    later = (' Listed as of %s, after this issue.' % safe_day(newest) if on and newest and newest > on else '')
    lis = []
    for cve, r in rows[:show]:
        status = r.get('status') or 'Status not stated'
        lis.append('<li class="kev-row rep-row"><a href="%s" title="%s"><span class="top mono"><span>%s · %s</span>'
                   '%s</span><span><strong>%s</strong></span><span class="rs-st">%s</span></a></li>' % (
                       e(r['href']), e(status), e(safe_day(r.get('date'))), e(cve),
                       '<span class="lock">LOCAL ONLY</span>' if r.get('local') else '', e(r['title']),
                       status_chip(status.split(',')[0]) + zero_day_pair(r.get('zero_day'))))
    links = []
    if PUBLISHED:
        links.append('<a href="%s">All published reports (%d)</a>' % (e(published.INDEX_HREF), len(PUBLISHED)))
    if LOCAL and any(r.get('local') for r in reps.values()):
        links.append('<a href="%s">Unpublished ones on your desk</a>' % e(LOCAL.desk_href()))
    return ('<section class="panel rep-panel"><h2 class="display">Recent reports</h2><p>AI-drafted analyst reports, '
            'newest first, with each one\'s Exploitation Status and Zero-Day.%s</p><ul>%s</ul>%s</section>'
            % (e(later), ''.join(lis), '<p>%s</p>' % ' · '.join(links) if links else ''))


def card(c):
    # New story is a pale yellow tag, Updated keeps the quiet blue one (the analyst,
    # 2026-11-02: the new tag should stand out). Its own color, never a lane's.
    flag = ('<span class="flag new">New story</span>' if c['status'] == 'new'
            else '<span class="flag">Updated</span>')
    chips = id_chips(c['kev'], c['ids'])
    if PUBLIC:
        # the public card folds its 'Grouped by AI on shared terms' line, so the chip the
        # weekly row shows keeps the AI grouping in view (spec T3)
        chips.append(grouping_chips(c.get('ai_terms'), c.get('link_how')))
    counts = c['counts'] + (' · %s' % c['since'] if c['since'] else '')
    chips.append('<span class="counts mono">%s</span>' % e(counts))
    # the afternoon update's marks (A3, A4, B4): Added on a story first seen in an update,
    # '+2 added 5:02 PM ET' once per update time for the headlines and posts a card
    # gained, and the card's Moved mark; the New story or Updated tag stays as it was
    marks = [added_mark(c['added_at'])] if c.get('added_at') else []
    gained = card_gained(c)
    marks +=['<span class="mark added">+%d added %s</span>' % (n, e(mark_clock(t))) for t, n in sorted(gained.items())]
    if c.get('moved'):
        marks.append(moved_mark(c['moved']))
    if marks:
        # a block of its own, so a screen reader reads the marks apart from the card's
        # meta line (UI review of PR 3, finding 6)
        flag = '<p class="head-marks">%s%s</p>' % (flag, ''.join(marks))
    out = ['<article class="card" id="%s">' % e(c['id']),
           '<div class="card-head"><h3>%s</h3>%s</div>' % (e(c['title']), flag),
           '<div class="chips">%s</div>' % ''.join(chips)]
    if c.get('known_as'):
        # where a curated name came from (names build P2), right under the chips in the
        # 'Also called' style, since it may be the only place the card explains its title:
        # among the grey notes it sat after an AI summary that could name another flaw
        # (first-run check of P2, 2026-11-29). Ended like the notes; a saved issue without
        # it shows none. Each name's 'Known as' is the muted label, the second after '; '
        # too (UI review of the follow-up, L1). The known-as class is a hook for tests; it
        # has no style of its own.
        text = c['known_as']
        text = text[len('Known as '):] if text.startswith('Known as ') else text
        label = '<span class="lbl">Known as </span>'
        out.append('<p class="aliases known-as">%s%s.</p>' % (label, e(text).replace('; Known as ', '; ' + label)))
    # the story's other names right after, so the two name lines sit together above the
    # Exploitation Status line (UI review of the follow-up, L2)
    if c['aliases']:
        out.append('<p class="aliases"><span class="lbl">Also called </span>%s</p>' % e(', '.join(c['aliases'])))
    if c.get('conflict'):
        # a listed name whose learned ids differ (names P4, spec S3.7): both id sets in
        # words, beside the other name lines; a saved issue without it shows none. Its
        # label is ink and bold, a warning set apart by lightness and weight, not hue,
        # and ids never break at the hyphen (UI review of P4)
        out.append('<p class="aliases name-conflict"><span class="lbl">Name conflict: </span>%s.</p>'
                   % nw_ids(c['conflict']))
    out.append(status_line(c['ids']))
    if c.get('summary'):
        out.append(ai_summary(c['summary']))
    lines, folded = c['evidence'] + c['learned'], []
    if PUBLIC:
        lines, folded = split_notes(lines)
    # the public render keeps each CVE id on one line, as its folded lines do; the private
    # pages print as before
    why = ['<li>%s</li>' % (nw_ids(w) if PUBLIC else e(w)) for w in lines]
    fp = c.get('first_post')
    if fp:
        # a researcher's post that came before any outlet (the analyst, 2026-11-12)
        why.append('<li>%s</li>' % link(fp['text'], fp['link']))
    if why:
        out.append('<ul class="why">%s</ul>' % ''.join(why))
    heads = [row(r, show_notes=not PUBLIC) for r in c['items']]
    out.append('<ol class="heads">%s</ol>' % ''.join(heads[:SHOW_HEADLINES]))
    rest = heads[SHOW_HEADLINES:]
    if rest:
        out.append('<details><summary>%d more headline%s</summary><ol class="heads">%s</ol></details>' % (
            len(rest), '' if len(rest) == 1 else 's', ''.join(rest)))
    if PUBLIC:
        inner = ('<ul class="why">%s</ul>' % ''.join('<li>%s</li>' % nw_ids(w) for w in folded) if folded else '') + \
            sorted_heads(c['items'])
        if inner:
            out.append(sorted_toggle(inner))
    if c.get('social'):
        out.append('<p class="social-head">%s</p>%s' % (e(POSTS_NOTE), posts_block(c['social'], SHOW_POSTS)))
    out.append('</article>')
    return '\n'.join(out)


def shown_count(ln):
    """The cards and rows a daily lane prints: a row merged from several stories
    (merged_rows) counts once, as on the weekly page. The saved counts are untouched."""
    return len(ln['cards']) + len(merged_rows(ln['compact']))


def lane_count(ln):
    """The lane head's count: its stories (or items, in a lane with no card), and when a
    merged row stands for several, the rows they take too ('6 stories in 2 rows'), so the
    head, the 'One row for N stories' note and the footer's totals agree (the UI review of
    2026-11-19). The lane pill and the contents list give the rows alone."""
    n, shown = len(ln['cards']) + len(ln['compact']), shown_count(ln)
    words = '%d %s' % (n, 'item' if n == 1 else 'items') if not ln['cards'] else \
        '%d %s' % (n, 'story' if n == 1 else 'stories')
    return words if shown == n else '%s in %d %s' % (words, shown, 'row' if shown == 1 else 'rows')


def toc(lanes, note, first=''):
    """The pinned 'In this issue' list, in its own column left of the stories.
    lanes: [(section id, lane key, name, count, is a group)]. note: a fixed line under
    the list. A group is indented under its lane. LANE_SCRIPT marks the one in view; on
    a narrow screen the lane pills stand in. first: a list item to put before the lanes
    (the Investigate today panel's link, inv_link)."""
    lis = [first] if first else []
    for sid, key, name, n, sub in lanes:
        k = key if key in LANE_COLORS else 'new'
        lis.append('<li%s><a data-lane="%s" href="#%s" style="--lane:var(--%s)"><span class="swatch" aria-hidden="true" '
                   'style="background:var(--%s)"></span>%s<span class="n mono">%d</span></a></li>' % (
                       ' class="sub"' if sub else '', e(sid), e(sid), k, k, e(name), n))
    return ('<nav class="panel toc" aria-label="In this issue"><h2 class="display">In this issue</h2><ol>%s</ol>'
            '<p>%s</p></nav>' % (''.join(lis), e(note)))


def nest(lanes):
    """[(lane, [its groups])] in page order. A lane naming another as 'group_of' (Supply
    chain inside Reported exploitation, since 2026-11-01) is shown inside it; an issue
    saved before that has none, and its lanes stand alone as they did."""
    keys = {ln['key'] for ln in lanes}
    out, groups = [], {}
    for ln in lanes:
        if ln.get('group_of') in keys:
            groups.setdefault(ln['group_of'], []).append(ln)
        else:
            out.append(ln)
    return [(ln, groups.get(ln['key'], [])) for ln in out]


def toc_rows(nested, count, prefix=''):
    """toc()'s rows for nested lanes, each group right after its lane."""
    return [(prefix + x['key'], x['key'], x['name'], count(x), x is not ln)
            for ln, groups in nested for x in [ln] + groups]


def lane_body(ln):
    out = [card(c) for c in ln['cards']]
    if ln['compact']:
        out.append('<div class="box"><h3>%s</h3><ul class="rows">%s</ul></div>' % (SINGLES, ''.join(
            row(r, story_anchor=True, fold_notes=PUBLIC) for r in merged_rows(ln['compact']))))
    if ln['rollups']:
        out.append('<div class="box"><h3>Patch roll-ups</h3><ul class="rows">%s</ul></div>' % ''.join(
            row(r, fold_notes=PUBLIC) for r in ln['rollups']))
    return out


def lane_section(ln, groups=()):
    """A lane and, inside it, its groups, each with its own heading and rule."""
    k = ln['key'] if ln['key'] in LANE_COLORS else 'new'
    out = ['<section class="lane" id="%s">' % e(ln['key']),
           '<div class="lane-head"><span class="swatch" aria-hidden="true" style="background:var(--%s)"></span>'
           '<h2 class="display">%s</h2><span class="count mono">%s</span><p>%s</p></div>' % (
               k, e(ln['name']), e(lane_count(ln)), e(ln['rule']))]
    body = lane_body(ln)
    if body:
        out += body
    elif any(lane_body(g) for g in groups):
        out.append('<p class="empty">Nothing new in this lane outside %s.</p>' % e(
            ' and '.join(g['name'] for g in groups)))
    else:
        out.append('<p class="empty">Nothing new in this lane.</p>')
    for g in groups:
        gk = g['key'] if g['key'] in LANE_COLORS else 'new'
        out += ['<section class="lane group" id="%s" style="--lane:var(--%s)">' % (e(g['key']), gk),
                '<div class="lane-head"><span class="swatch" aria-hidden="true" style="background:var(--%s)"></span>'
                '<h3 class="display">%s</h3><span class="count mono">%s</span><p>%s</p></div>' % (
                    gk, e(g['name']), e(lane_count(g)), e(g['rule']))]
        out += lane_body(g) or ['<p class="empty">Nothing new in this group.</p>']
        out.append('</section>')
    out.append('</section>')
    return '\n'.join(out)


# the outcome as the issue file saves it (priority.INVESTIGATE); the page reads saved issues only
INVESTIGATE = 'Investigate today'


def page_anchors(d):
    """The story ids a link on the daily page can jump to: every card, and every compact
    row that stands for a story."""
    out = set()
    for ln in d.get('lanes') or []:
        out.update(c['id'] for c in ln.get('cards') or [])
        out.update(r['story'] for r in ln.get('compact') or [] if r.get('story'))
    return out


def investigate_rows(d):
    """(state, rows) for the Investigate today panel: state None when the issue has no
    panel (saved before 2026-11-17), 'failed' when the marker failed, else 'ok'; rows
    the version 1 Investigate today rows, stories first, as investigate_section prints
    them."""
    m = d.get('priority') or {}
    if not m.get('shown'):
        return None, []
    if m.get('error'):
        return 'failed', []
    anchors = page_anchors(d)
    rows = [one_inv_row(r, anchors) for r in m.get('stories') or [] if r.get('outcome') == INVESTIGATE]
    rows += [one_inv_row(r, anchors) for r in m.get('items') or [] if r.get('outcome') == INVESTIGATE]
    return 'ok', rows


def one_inv_row(r, anchors, extra=''):
    """One Investigate today row from the marker's record of a story (with 'id') or an
    item (with 'link'), with 'In this panel since 5:02 PM ET' when an update first read it
    at Investigate today (D2). extra goes after the title: what a kept row reads now (kept_rows)."""
    if 'id' in r or 'link' not in r:
        on_page = r.get('id') in anchors
        title = ('<a href="#%s"><strong>%s</strong></a>' % (e(r['id']), e(r['title'])) if on_page
                 else '<strong>%s</strong>' % e(r['title']))
        top = r.get('key') if r.get('key') and r.get('key') != r.get('title') else ''
        # a KEV listing no outlet covers has no card to jump to: the KEV panel's own words
        # say so (UI review, 2026-11-17: GPUStack's bold title looked like a link)
        state = '<span class="uncovered">no coverage</span>' if not on_page and r.get('kev_only') else ''
    else:
        h = safe_href(r.get('link'))
        top, state = r.get('source') or '', ''
        title = '<a href="%s"><strong>%s</strong></a>' % (e(h), e(r['title'])) if h else '<strong>%s</strong>' % e(
            r['title'])
    if r.get('added_at'):
        # its own words: 'Added' on the page means fetched at the update, and a row can
        # join the panel without being new (UI review of PR 3, the analyst's call 2026-11-23)
        extra = '<span class="mark added">In this panel since %s</span>' % e(mark_clock(r['added_at'])) + extra
    return inv_row(top, title, r.get('reasons'), state, extra)


def kept_rows(d):
    """The rows an update kept in the panel after they stopped reading Investigate today
    (digest.stamp_priority, D3), each saying what it reads after that update and why:
    'Reads Watch for change after the 5:02 PM ET update', or, for a story the update no
    longer reads on its own (its items joined another story), 'Not read on its own after
    the 5:02 PM ET update'."""
    m = d.get('priority') or {}
    if not m.get('shown') or m.get('error'):
        return []
    anchors, out = page_anchors(d), []
    for r in m.get('kept') or []:
        when = 'the %s update' % mark_clock(r['at']) if r.get('at') else 'the update'
        what = ('Not read on its own after %s' % when if r.get('gone') or not r.get('outcome')
                else 'Reads %s after %s' % (r['outcome'], when))
        out.append(one_inv_row(dict(r, added_at=None), anchors, '<span class="inv-kept">%s</span>' % e(what)))
    return out


def failed_rows(d):
    """(the failed check's time, the time of the edition whose rows are kept, the rows)
    for a marker that failed at an update (D4): the rows last published stay, under the
    dashed border. None when the marker did not fail at an update."""
    m = d.get('priority') or {}
    if not m.get('error') or not m.get('failed_at') or not m.get('kept'):
        return None
    # 'kept_at' since 2026-11-23 (code review of PR 3, F3): a second failed update keeps
    # the same morning rows; before it, the last edition before the failure
    shown = m.get('kept_at')
    if not shown:
        eds = [x['at'] for x in d.get('editions') or [] if isinstance(x.get('at'), str)]
        before = [t for t in eds if isinstance(m['failed_at'], str) and t < m['failed_at']]
        shown = before[-1] if before else edition_times(d)[0]
    anchors = page_anchors(d)
    return m['failed_at'], shown, [one_inv_row(dict(r, added_at=None), anchors) for r in m['kept']]


def investigate_section(d):
    """'Investigate today' at the top of the side column, on the daily page only (the
    analyst, 2026-11-17, after the second shadow review): the priority marker's version 1
    outcomes at Investigate today, stories first, each with the marker's reasons. Not the
    day's full list: Watch and Read only stay in the issue file and on the desk. Shown only
    for an issue whose marker says so ('shown', written since 2026-11-17), so a past page
    re-rendered under a newer run keeps the look it was published with. Three states: the
    rows, nothing today, and the check did not run, which has a dashed border so it does
    not read as a quiet day. The contents list and the lane pills link to it first, since
    below 1280 px the side column falls under the lanes."""
    state, rows = investigate_rows(d)
    if state is None:
        return ''
    profile = (d.get('priority') or {}).get('profile')
    head = ('<section class="panel inv-panel%s" id="investigate" aria-labelledby="inv-h"><h2 class="display" '
            'id="inv-h">Investigate today</h2><p>Attacks or scanning reported, something new since the story was '
            'last in an issue, and CISA asks agencies to check for compromise, or it matches your team profile%s.</p>'
            % (' inv-failed' if state == 'failed' else '', ', %s' % e(profile) if profile else ''))
    if state == 'failed':
        failed = failed_rows(d)
        if failed:
            # the check failed at an update: the rows last published stay (D4)
            at, shown, kept = failed
            return head + ('<p class="inv-state">%s</p><ul>%s</ul></section>' % (e(
                'The %s check failed; these are the rows from %s.' % (mark_clock(at), mark_clock(shown))), ''.join(kept)))
        return head + ('<p class="inv-state">The check that fills this panel failed on this run, so it cannot say '
                       'whether today is quiet: read the lanes as usual.</p></section>')
    kept = kept_rows(d)
    if not rows and not kept:
        return head + '<p class="inv-state">Nothing today.</p></section>'
    # rows an update took off Investigate today stay below their own heading, so they do
    # not read as still listed and 'Nothing today' does not sit over them (UI review of
    # PR 3, finding 2)
    eds = edition_times(d)[1]
    when = ' after the %s update' % mark_clock(eds[-1]['at']) if eds else ''
    out = head + ('<ul>%s</ul>' % ''.join(rows) if rows else
                  '<p class="inv-state">%s</p>' % e('Nothing is at Investigate today%s.' % when))
    if kept:
        out += '<p class="inv-kept-head">%s</p><ul class="inv-kept-rows">%s</ul>' % (
            e('No longer at Investigate today%s:' % when), ''.join(kept))
    return out + '</section>'


CVE_IN_REASON = re.compile(r'\((CVE-\d{4}-\d+)\)')
CVE_ID = re.compile(r'CVE-\d{4}-\d+')


def merge_reasons(reasons):
    """Reasons that differ only in their '(CVE id)' as one line naming every id, in
    first-seen order: PHP2Shell's 'Attacks now reported by SecurityWeek and The Hacker
    News' printed once per CVE (UI review, 2026-11-17)."""
    out, ids = [], {}
    for x in reasons or []:
        ks = CVE_IN_REASON.findall(x)
        if len(ks) != 1:
            out.append(x)
            continue
        shape = CVE_IN_REASON.sub('(@ids@)', x)
        if shape in ids:
            ids[shape].append(ks[0])
        else:
            ids[shape] = [ks[0]]
            out.append(shape)
    return [x.replace('(@ids@)', '(%s)' % (', '.join(ids[x][:-1]) + ' and ' + ids[x][-1] if len(ids[x]) > 1
                                           else ids[x][0])) if x in ids else x for x in out]


def inv_row(top, title, reasons, state='', extra=''):
    # a CVE id never breaks across lines in the narrow column
    why = ''.join('<li>%s</li>' % CVE_ID.sub(lambda m: '<span class="nw">%s</span>' % m.group(0), e(x))
                  for x in merge_reasons(reasons))
    return ('<li class="kev-row inv-row">%s%s%s%s</li>' % (
        '<span class="top mono"><span>%s</span>%s</span>' % (e(top), state) if top or state else '', title,
        '<span class="inv-marks">%s</span>' % extra if extra else '', '<ul class="inv-why">%s</ul>' % why if why else ''))


# a KEV entry no story holds, named in a patch roll-up's headline (digest.rollup_names_kev)
ROLLUP_STATE = '<span class="covered">in a patch roll-up</span>'
# a KEV entry no story holds, covered only by a Metasploit Wrap Up, whose row under
# Research lists the CVE; a plain 'in a story' sent readers looking for a card that
# does not exist (since 2026-11-17)
MODULE_STATE = '<span class="covered">in a Metasploit roll-up</span>'


def kev_section(d):
    rows = d['kev']
    if not rows:
        return ''
    days = d['window_days']
    none = sum(1 for r in rows if not r['covered'])
    cap = '%s. %s' % ('Last %d days' % days if days else 'In the feed window',
                      'All have coverage in these sources.' if not none else
                      '%d %s no coverage in these sources yet.' % (none, 'has' if none == 1 else 'have'))
    lis = []
    for r in rows:
        state = ('<a class="covered" href="#%s">in a story</a>' % e(r['story']) if r['covered'] and r['story'] else
                 MODULE_STATE if r.get('via') == 'module' else
                 ROLLUP_STATE if r.get('via') == 'rollup' else
                 '<span class="covered">in a story</span>' if r['covered'] else
                 '<span class="uncovered">no coverage</span>')
        # an entry an update added, or one an update's move marked (A2, D1)
        marks = row_marks({'added_at': r.get('added_at'), 'moved': r.get('moved')})
        lis.append('<li class="kev-row"><span class="top mono"><span>%s · %s</span>%s</span>'
                   '<span><strong>%s</strong>, %s</span>%s</li>' % (e(r['date']), e(r['cve']), state, e(r['product']),
                                                                 e(r['name']), marks))
    return ('<section class="panel"><h2 class="display">Added to CISA KEV</h2><p>%s</p><ul>%s</ul></section>'
            % (e(cap), ''.join(lis)))


def triage_section(d):
    posts = d.get('triage_posts') or []
    if not d['triage'] and not posts:
        return ''
    # one unbreakable span per id, so a line never breaks inside an id; copying still
    # gives plain space-separated ids
    ids = lambda xs: '<pre class="ids mono">%s</pre>' % ' '.join('<span>%s</span>' % e(i) for i in xs)
    out = ['<section class="panel"><h2 class="display">CVE ids in this issue</h2>']
    if d['triage']:
        out.append('<p>Every CVE id the stories and exploit module roll-ups in this issue hold, to copy for '
                   'triage.</p>' + ids(d['triage']))
    if posts:
        # apart from the story ids, in a block of their own, so copying one never takes the
        # other (the analyst, 2026-11-18). No 'unverified' tag: since 2026-11-02 no post is
        # tagged so, because nothing here verifies an outlet either
        out.append('<p>Named only in social posts: ids the posts in the Social posts panel carry that no '
                   'story holds.</p>' + ids(posts))
    out.append('</section>')
    return ''.join(out)


def social_section(d):
    ps = d.get('social') or []
    if not ps:
        return ''
    n = len(ps)
    return ('<section class="panel"><h2 class="display">Social posts</h2><p>%d post%s not on a story card: about a '
            'story with no card today, or about a flaw or attack no story holds. Shown as written.</p>%s'
            '</section>' % (n, '' if n == 1 else 's', posts_block(ps, SHOW_PANEL_POSTS)))


MONTH_DAY = re.compile(r'\b([A-Z][a-z]{2}) (\d{1,2})\b')
ONE_WORD_HANDLE = re.compile(r'^(\S+), (\w+)$')
HOST_WORD = re.compile(r'\b(via|against) (?=[\w.-]+\.\w)')
CHECKED = re.compile(r'\bchecked (?=against&nbsp;)')
FIRST_CLAUSE = 24   # the longest first clause of a feed's state kept on one line


def keep_together(name, state):
    """(name, state), escaped, so the narrow Sources column does not split what reads as
    one thing (the export UI review and its recheck, 2026-12-01): a one-word handle and its
    platform ('MSNightmare2000,&nbsp;X'; a person's name keeps its normal space, so a line
    breaks after the comma, never between first and last name), a date's month and day,
    'via' or 'checked against' and the host after it, and the state's short first clause
    ('quiet since Nov 25') in a no-wrap span, so a longer state breaks at its commas.
    Done after escaping, which would otherwise turn the markup into text."""
    name = ONE_WORD_HANDLE.sub(r'\1,&nbsp;\2', e(name))

    def joined(text):
        # a date's month and day, and 'via' or 'checked against' with the host after it
        return CHECKED.sub('checked&nbsp;', HOST_WORD.sub(r'\1&nbsp;', MONTH_DAY.sub(r'\1&nbsp;\2', e(text))))
    head, sep, rest = state.partition(', ')
    if len(head) <= FIRST_CLAUSE:
        state = '<span class="nw">%s</span>%s%s' % (e(head), sep, joined(rest))
    else:
        state = joined(state)
    return name, state


def sources_section(d):
    """The Sources panel. A row whose state runs past the short first clause is marked
    long: in the narrow column its state drops below its name, so it gets room under it
    and an indent, to read as its name's and not the next one's (the social feeds UI
    review's recheck, 2026-12-02: no saved state of 21 characters or fewer dropped, every
    one of 28 or more did)."""
    groups = []
    for g in d['sources']:
        lis = ''.join('<li%s><span>%s</span><span class="mono"%s>%s</span></li>' % (
            ' class="long"' if len(f['state']) > FIRST_CLAUSE else '',
            name, ' title="%s"' % e(f['error']) if f['error'] else '', state)
            for f in g['feeds'] for name, state in [keep_together(f['name'], f['state'])])
        groups.append('<div class="feeds"><h3>%s</h3><ul>%s</ul></div>' % (e(g['kind']), lis))
    if not groups:
        return ''
    return ('<section class="panel"><h2 class="display">Sources</h2>%s'
            '<p>Quiet: the feed loaded, with nothing new this time. Possibly abandoned: no items for two weeks.</p>'
            '</section>' % ''.join(groups))


def left_out_name(date):
    return '%s-left-out.html' % date


def footer(d):
    c = d['counts']
    feeds = '%d sources, %d loaded' % (c['feeds'], c['loaded'])
    if d['failed']:
        feeds += ' (%s did not load)' % ', '.join(f['name'] for f in d['failed'])
    parts = ['%d in %s' % (c['in_stories'], counted(c['stories'], 'story', 'stories'))]
    if c['kev_alone']:
        parts.append('%d KEV %s with no coverage' % (c['kev_alone'], 'entry' if c['kev_alone'] == 1 else 'entries'))
    if c.get('kev_module'):
        parts.append('%d KEV %s covered by an exploit module roll-up' % (
            c['kev_module'], 'entry' if c['kev_module'] == 1 else 'entries'))
    if c.get('kev_rollup'):
        parts.append('%d KEV %s named in a patch roll-up' % (
            c['kev_rollup'], 'entry' if c['kev_rollup'] == 1 else 'entries'))
    if c['unkeyed']:
        parts.append('%d not linked to a story' % c['unkeyed'])
    if c['rollups']:
        parts.append('%d patch roll-up%s' % (c['rollups'], '' if c['rollups'] == 1 else 's'))
    if c.get('modules'):
        parts.append('%d exploit module roll-up%s' % (c['modules'], '' if c['modules'] == 1 else 's'))
    items = '%d new items: %s' % (c['items'], ', '.join(parts))
    sc = c.get('social') or {}
    if sc.get('posts'):
        items += '. %d social post%s: %d on cards, %d in the social panel, %d left out' % (
            sc['posts'], '' if sc['posts'] == 1 else 's', sc['on_cards'], sc['panel'], sc['left_out'])
    return ('<footer><div class="wrap"><span><strong>About this issue</strong></span><span>%s</span><span>%s</span>'
            '<a href="%s"><strong>%d items left out, with reasons</strong></a>'
            '<span>%s Coverage counts are a fact about each story, not a priority.</span>%s'
            '<a href="index.html">All issues</a></div></footer>' % (
                e(feeds), e(items), e(left_out_name(d['date'])), c['left_out'], e(edition_footer(d)),
                replayed_line(d.get('replayed'))))


def replayed_line(r):
    """Says that a replay remade the issue, when, under which commit, and how many items
    it placed differently, so a reader never mistakes a remade page for the morning's. The
    date is Eastern. A day an afternoon update changed is compared with the issue as last
    published, at that update's time ('against', G5); a one-run day with the morning's."""
    if not r:
        return ''
    try:
        at = datetime.fromisoformat(r['at'])
        try:
            at = eastern(at)
        except KeyError:   # no time zone data: the UTC date, as before PR 3 (code review F2)
            pass
        when = '%s %d' % (at.strftime('%b'), at.day)
    except (KeyError, TypeError, ValueError):
        when = 'later'
    base = "the morning's issue"
    if r.get('against'):
        try:
            base = 'the issue as last published at %s' % page_clock(r['against'])
        except (KeyError, TypeError, ValueError):
            base = 'the issue as last published'
    n = len(r.get('moved') or [])
    return ('<span>Remade %s from the day\'s saved feed items, under rules changed since (%s): %s from %s, '
            'which is kept in a backup.</span>' % (
                e(when), e('commit %s' % r['commit'] if r.get('commit') else 'commit unknown'),
                '%d item%s placed differently' % (n, '' if n == 1 else 's') if n else 'no item placed differently',
                base))   # built here from fixed words and a clock time, so not escaped (as before PR 3)


def inv_link(d):
    """(contents list item, lane pill) linking the Investigate today panel, or ('', ''):
    the first entries of both, with the row count (none when the marker failed). No
    data-lane, so LANE_SCRIPT's marking of the lane in view ignores them (UI review,
    2026-11-17: below 1280 px the panel sits under every lane)."""
    state, rows = investigate_rows(d)
    if state is None:
        return '', ''
    n = '<span class="n mono">%d</span>' % len(rows) if state == 'ok' else ''
    return ('<li><a href="#investigate" style="--lane:var(--exploited)"><span class="swatch" aria-hidden="true" '
            'style="background:var(--exploited)"></span>Investigate today%s</a></li>' % n,
            '<a class="pill inv-pill" href="#investigate">Investigate today %s</a>' % (
                '<span class="n">%d</span>' % len(rows) if state == 'ok' else ''))


def render_daily(d, weekly_href='weekly.html', days=None):
    """days: the week's date boxes for the masthead (day_nav), or None for none."""
    inv = inv_link(d)
    pills = inv[1] + ''.join('<a class="pill" data-lane="%s" href="#%s" style="background:var(--%s-bg);color:var(--%s)">%s '
                    '<span class="n">%d</span></a>' % (e(ln['key']), e(ln['key']), ln['key'], ln['key'], e(ln['name']),
                                                      shown_count(ln))
                    for ln in d['lanes'] if ln['key'] in LANE_COLORS)
    nested = nest(d['lanes'])
    contents = toc(toc_rows(nested, shown_count), 'Newest activity first.',
                   inv[0])
    body = [header(d['kicker'], 'Vulnerabilities and exploitation, grouped into stories. Every outlet keeps its '
                                'own headline.', 'daily', None, weekly_href, days, edition_line(d)),
            '<nav class="lanes wrap" aria-label="Lanes">%s<span class="meta">Newest activity first.</span></nav>' % pills,
            '<div class="layout wrap">%s<main>%s</main><aside>%s%s%s%s%s%s</aside></div>' % (
                contents, '\n'.join(lane_section(ln, groups) for ln, groups in nested),
                investigate_section(d), report_panel(on=d['date']), kev_section(d),
                social_section(d), triage_section(d), sources_section(d)),
            footer(d)]
    return page('%s, %s' % (TITLE, d['date']), '\n'.join(body),
                'Daily issue of vulnerability and exploitation stories, %s.' % d['date'], LANE_SCRIPT + POSTS_SCRIPT)


READ_LABEL = ('AI second read: a model read each item that put a story under Reported exploitation or its Supply '
              'chain group, with the article\'s text where it could be fetched, and said whether it reports a real '
              'attack. Each quote '
              'was checked against the item\'s text. Since 2026-11-17 a \'no attack\' verdict moves the item out '
              'of Reported exploitation unless its quote has one of the lane\'s attack, probing or supply chain '
              'phrases, \'in the wild\' or a honeypot word. Since 2026-11-18 a quote whose only such words are '
              'probing phrases, or that names a honeypot, sensor network or canary, with no victim, \'in the wild\', '
              '\'in attacks\', \'under attack\' or supply chain phrase, moves the item to Attackers probing instead; '
              'every other doubt is a flag.')
READ_VERDICTS = {'no attack': 'No attack reported', 'unclear': 'Unclear'}


def second_read_section(lc):
    """The second read's doubts, for the analyst to check, and what it could not read.
    The reasons are model output: escaped, and labeled."""
    if not lc:
        return ''
    doubts = [v for v in lc.get('items', []) if v.get('verdict') in READ_VERDICTS]
    lis = ''.join(
        '<li><span class="src"><strong>%s</strong><br>%s</span><span class="head">%s'
        '<span class="note">&#x27;%s&#x27; (%s)</span><span class="meta">%s</span></span></li>' % (
            source_html(v['source']), e(READ_VERDICTS[v['verdict']] + (
                '' if not v.get('moved') else ', moved to Attackers probing' if v.get('to') == 'probing'
                else ', moved out of the lane')),
            link(v['title'], v['link']), e(v['quote']),
            'in the article' if v.get('where') == 'article' else 'in the feed text', e(v.get('why', '')))
        for v in doubts)
    facts = '%d item%s read, %d with the article\'s text, %d doubt%s.' % (
        lc.get('read', 0), '' if lc.get('read', 0) == 1 else 's', lc.get('fetched', 0), len(doubts),
        '' if len(doubts) == 1 else 's')
    runs = [x for x in lc.get('by_run') or [] if x.get('at')]
    if len(runs) > 1:
        # a day an afternoon update read again: each run's count (E2)
        try:
            facts = '%s read at %s%s; %d with the article\'s text, %d doubt%s.' % (
                counted(runs[0].get('read', 0), 'item', 'items'), page_clock(runs[0]['at']),
                ''.join(', %d at %s' % (x.get('read', 0), page_clock(x['at'])) for x in runs[1:]),
                lc.get('fetched', 0), len(doubts), '' if len(doubts) == 1 else 's')
        except (KeyError, TypeError, ValueError):
            pass
    if lc.get('dropped'):
        facts += (' %d verdict%s failed the quote check and %s not counted; each is saved with its reason in the '
                  'issue file.' % (len(lc['dropped']), '' if len(lc['dropped']) == 1 else 's',
                                   'is' if len(lc['dropped']) == 1 else 'are'))
    if lc.get('error'):
        facts = 'The second read did not run: %s.' % lc['error']
    extra = []
    if lc.get('not_fetched'):
        extra.append('<details><summary>Article text not fetched for %d item%s</summary><ul class="rows">%s</ul>'
                     '</details>' % (len(lc['not_fetched']), '' if len(lc['not_fetched']) == 1 else 's', ''.join(
                         '<li><span class="src"><strong>%s</strong></span><span class="head">%s'
                         '<span class="meta">%s</span></span></li>' % (source_html(x['source']), e(x['title']),
                                                                       e(x['why'])) for x in lc['not_fetched'])))
    if lc.get('not_read'):
        extra.append('<p>%d more item%s than one read takes were not read.</p>' % (
            len(lc['not_read']), '' if len(lc['not_read']) == 1 else 's'))
    return ('<section class="box"><h2 class="display">Second read of Reported exploitation</h2>'
            '<p class="ai-label">%s</p><p>%s</p>%s%s</section>' % (
                e(READ_LABEL), e(facts), '<ul class="rows">%s</ul>' % lis if lis else '', ''.join(extra)))


def render_left_out(d):
    out = [header(d['kicker'], 'What this issue left off the page, and why.', None, '%s.html' % d['date'], None,
                  edition=edition_line(d)),
           '<div class="wrap page">',
           '<p><a href="%s.html">Back to the issue</a></p>' % e(d['date'])]
    # the second read opens the page, above the in-scope list, as how-it-works.md says:
    # on Nov 2 four unmatched items pushed it below the fold
    out.append(second_read_section(d.get('lane_check')))
    if d['queue']:
        out.append('<section><h2 class="display">In scope, not linked to a story</h2>'
                   '<p>These read as vulnerability, exploitation or supply chain coverage but matched no story. '
                   'Often the vendor, product or flaw name is not yet in the digest\'s name list; some are left '
                   'apart on purpose, because a broad name would pull unrelated headlines into one story. They are '
                   'on the issue page as single items.</p>'
                   '<ul class="rows">%s</ul></section>' % ''.join(row(r) for r in d['queue']))
    out.append('<section><h2 class="display">Left out</h2><p>Not coverage of one vulnerability or its exploitation: '
               'off-topic items, and roundups even when they name CVEs, grouped by reason. Listed so a wrong '
               'call is visible; nothing is dropped. Something here that '
               'belongs on the issue page means the digest\'s word lists need a change.</p></section>')
    for g in d['left_out']:
        out.append('<section class="box"><h3>%s (%d)</h3><ul class="rows">%s</ul></section>' % (
            e(g['reason']), len(g['items']), ''.join(row(r) for r in g['items'])))
    if not d['left_out']:
        out.append('<p>Nothing was left out.</p>')
    social = d.get('social_left_out') or []
    if social:
        out.append('<section class="box"><h3>Social posts that name no flaw or attack (%d)</h3><ul class="rows">%s'
                   '</ul></section>' % (len(social), ''.join(
                       row(dict(p, title=p['text'] if len(p['text']) <= 240 else p['text'][:240].rsplit(' ', 1)[0]
                                + ' …')) for p in social)))
    counts = d.get('social_left_out_counts') or []
    if counts:
        # feeds whose off-topic posts are counted, never printed (the analyst, 2026-11-12)
        out.append('<section class="box"><h3>Posts counted, not shown (%d)</h3><p>%s</p><ul class="rows">%s'
                   '</ul></section>' % (sum(c['count'] for c in counts), e(COUNTED_NOTE), ''.join(
                       '<li><span class="src">%s</span><span class="head">%d post%s that name no flaw or attack'
                       '</span></li>' % (source_html(c['source']), c['count'], '' if c['count'] == 1 else 's')
                       for c in counts)))
    out.append('</div>')
    return page('Left out, %s' % d['date'], '\n'.join(out))


COUNTED_NOTE = ('These accounts post mostly breach claims, ads or personal posts, so their posts that name no '
                'flaw or attack are counted here and not printed.')


# The index is where a first-time reader lands: who this is for, the one decision it
# supports, and what it will not do, before the list of issues.
ABOUT = ('A daily read for one vulnerability-intelligence analyst: vulnerability and exploitation coverage '
         'from agencies, security news, vendor research teams and researchers on social media, grouped into '
         'stories and filed by what each source reports. It supports one decision: which stories and CVE ids '
         'get the analyst\'s time today. The daily issue sorts stories by newest activity, never by coverage, '
         'and since 2026-11-17 opens its side column with the ones to investigate today: attacks reported, '
         'something new, and CISA asking agencies to check for compromise or a match to the team profile; '
         'the weekly issue puts the most-covered stories first, labeled as coverage, not priority. It does not '
         'verify what sources claim (a tip sheet, not evidence), and does not blend sources: every outlet keeps '
         'its own headline.')


def render_index(issues, weekly_href='weekly.html'):
    """issues: [(date, stories or None)], newest first."""
    lis = ''.join('<li><span class="src"><strong>%s</strong></span><span class="head">'
                  '<a href="%s.html">Daily issue</a>%s</span></li>' % (
                      e(date), e(date), '<span class="meta">%s</span>' % counted(n, 'story', 'stories') if n is not None else '')
                  for date, n in issues)
    body = [header('ALL ISSUES', 'Every daily issue, newest first.', None, None, weekly_href),
            '<div class="wrap page"><p class="about">%s</p><ul class="rows">%s</ul></div>' % (
                e(ABOUT), lis or '<li>No issues yet.</li>')]
    return page('%s: all issues' % TITLE, '\n'.join(body))


# ------------------------------------------------------------------------- weekly

WEEK_DAYS = 7
BUSIEST = 5


def week_start(date):
    """The Sunday that starts date's week ('YYYY-MM-DD' strings). Weeks run Sunday to
    Saturday since 2026-11-02 (the analyst); before that the weekly page rolled over the
    last seven days."""
    d = datetime.strptime(date, '%Y-%m-%d')
    return (d - timedelta(days=(d.weekday() + 1) % 7)).strftime('%Y-%m-%d')


def week_dates(date):
    """The seven dates of date's week, Sunday to Saturday."""
    d = datetime.strptime(week_start(date), '%Y-%m-%d')
    return [(d + timedelta(days=n)).strftime('%Y-%m-%d') for n in range(WEEK_DAYS)]


def week_page(date):
    """The file name of date's weekly page. weekly.html is a copy of the newest week's."""
    return 'week-%s.html' % week_start(date)


def week_nav(date, have, current=None):
    """day_nav()'s data for date's week. have: every date with an issue."""
    dates = week_dates(date)
    first = datetime.strptime(dates[0], '%Y-%m-%d')
    prev = (first - timedelta(days=7)).strftime('%Y-%m-%d')
    nxt = (first + timedelta(days=7)).strftime('%Y-%m-%d')
    return {'dates': dates, 'have': set(have), 'current': current, 'newest': max(have) if have else date,
            'prev': week_page(prev) if any(dt in have for dt in week_dates(prev)) else None,
            'next': week_page(nxt) if any(dt in have for dt in week_dates(nxt)) else None}


def day_short(date):
    d = datetime.strptime(date, '%Y-%m-%d')
    return '%s %d' % (d.strftime('%b'), d.day)


def week_sorted(rows):
    """Newest issue first, then by title. For Single items, which have one item each."""
    return sorted(sorted(rows, key=lambda s: s['title'].lower()), key=lambda s: s['last'], reverse=True)


def coverage_sorted(rows):
    """The weekly story cards, most sources first, then most social posts, then newest
    issue, then title (the analyst, 2026-11-02). Coverage, labeled as coverage on the
    page; the daily page still sorts by newest activity."""
    return sorted(week_sorted(rows), key=lambda s: (-len(s['sources']), -len(s['posts'])))


def fold_groups(lanes):
    """The weekly page's lanes, each group's stories sorted in among its lane's, where
    their group chip marks them. In a grid of cards a group heading split its lane in
    two, so since 2026-11-01 the weekly page shows Supply chain as a chip; the daily
    page keeps the heading. A lane with no groups is returned as it is."""
    out = []
    for ln, groups in nest(lanes):
        if groups:
            ln = dict(ln, rows=coverage_sorted(ln['rows'] + [s for g in groups for s in g['rows']]),
                      # one row per article across the lane and its group too (one_row_per_article)
                      compact=week_sorted(one_row_per_article(
                          ln['compact'] + [s for g in groups for s in g['compact']])))
        out.append(ln)
    return out


def story_ids(d):
    """Every story id an issue holds, on a card or a single item's row."""
    return {c['id'] for ln in d['lanes'] for c in ln['cards']} | {
        r['story'] for ln in d['lanes'] for r in ln['compact'] if r.get('story')}


READ_PREFIX = 'AI second read:'


def one_row_per_article(rows):
    """A lane's single items with one row per article: an article naming several CVEs
    opens a one-item story per id (stories never merge), and the weekly page, which shows
    no 'Also in' notes, printed the same headline once per id. Rapid7's ONLYOFFICE post
    (Nov 16, five CVEs) filled Research and exploit development with five identical rows,
    and SANS ISC's LiteLLM/Starlette scans took two under Attackers probing (2026-11-18).
    The merged row lists every id, in order, and says KEV when any of them is listed."""
    out, by_link = [], {}
    for s in rows:
        first = by_link.get(s['latest']['link'])
        if first is None:
            # a copy, so a merge never changes the story another list holds
            first = by_link[s['latest']['link']] = dict(s, latest=dict(s['latest']))
            out.append(first)
            continue
        first['ids'] = first['ids'] + [i for i in s['ids'] if i not in first['ids']]
        first['kev'] = first['kev'] or s['kev']
        first['latest']['read'] = first['latest'].get('read') or s['latest'].get('read', '')
    return out


def build_weekly(issues, date):
    """The weekly issue's data for date's week, Sunday to Saturday, from the daily issues.

    issues: {date: issue data}; it may hold other weeks' issues too, which say which
    stories were already in an earlier issue (those get no New tag) and whether the
    page links a previous and a next week. A day with no issue shows as an empty square,
    and a day after the newest issue as a day still to come. Counts are items new in
    that day's issue; an item is counted once even if a rerun with --all repeats it.
    """
    dates = week_dates(date)
    have = sorted(issues)
    before = set()
    for dt in have:
        if dt < dates[0]:
            before |= story_ids(issues[dt])
    stories, lane_of, seen = {}, {}, set()
    kev = {}
    for dt in dates:
        d = issues.get(dt)
        if not d:
            continue
        for ln in d['lanes']:
            rows = [(c['id'], c, c['items']) for c in ln['cards']]
            rows += [(r['story'] or 'link:' + r['link'], None, [r]) for r in ln['compact']]
            for sid, c, items in rows:
                s = stories.setdefault(sid, {'id': sid, 'days': {}, 'items': [], 'posts': [], 'last': dt})
                s['last'] = dt
                s['title'] = c['title'] if c else items[0].get('name') or items[0]['title']
                if c and c.get('ai_terms'):
                    s['ai_terms'] = list(c['ai_terms'])
                    s.setdefault('ai_titles', set()).add(c['title'])
                if c and c.get('link_how'):
                    s['link_how'] = c['link_how']
                s['card'] = c is not None
                s['ids'] = (c or items[0]).get('ids', [])
                s['kev'] = (c or items[0]).get('kev', '') or s.get('kev', '')
                s['story'] = not sid.startswith('link:')
                lane_of[sid] = ln['key']
                for it in items:
                    if (sid, it['link']) in seen:
                        continue
                    seen.add((sid, it['link']))
                    s['items'].append(dict(it, issue=dt))
                    s['days'][dt] = s['days'].get(dt, 0) + 1
                # the researcher post that came before the outlets, from the day it opened
                if c and c.get('first_post') and not s.get('first_post'):
                    s['first_post'] = dict(c['first_post'])
                # social posts on the card count toward the order, never toward the items;
                # a relay feed's posts (Dark Web Informer) never count (the analyst, 2026-11-12),
                # nor does a post only an AI grouping put on the card (the posts trial, 2026-11-17)
                for p in (c or {}).get('social') or []:
                    if p.get('relay') or p.get('ai_match'):
                        continue
                    if (sid, 'post', p.get('link')) not in seen:
                        seen.add((sid, 'post', p.get('link')))
                        s['posts'].append(p)
        for r in d['kev']:
            # each daily panel looks back window_days, so an entry from before Sunday is
            # in this week's first issues; the weekly panel says 'this week'
            if not dates[0] <= r.get('added', dates[0]) <= dates[-1]:
                continue
            prev = kev.get(r['cve'])
            # the strongest coverage any day saw: a story, then a wrap-up, then a roll-up
            vias = (r.get('via'), (prev or {}).get('via'))
            kev[r['cve']] = dict(r, covered=r['covered'] or bool(prev and prev['covered']),
                                 via=next((v for v in ('story', 'module', 'rollup') if v in vias), None),
                                 issue=dt if r['story'] else (prev or {}).get('issue'),
                                 story=r['story'] or (prev or {}).get('story'))
    present = [dt for dt in dates if dt in issues]
    end = present[-1] if present else date
    newest = have[-1] if have else date
    # lane names and groups from the newest issue, so a renamed lane reads the same on the
    # weekly page as on today's ('Exploited in the wild' became 'Reported exploitation' on
    # 2026-11-01, and Supply chain became its group the same day)
    order = next(([(ln['key'], ln['name'], ln.get('group_of')) for ln in issues[dt]['lanes']]
                  for dt in reversed(present)), [])
    lanes = {k: dict({'key': k, 'name': n, 'rows': [], 'compact': []}, **({'group_of': g} if g else {}))
             for k, n, g in order}
    # An AI card is titled from one of its headlines (since 2026-11-19) while its id comes
    # from its terms, so one id can carry two titles over a week and two ids one title
    # (the code review, 2026-11-19: N-able's Nov 10 and Nov 12 cards would both read
    # 'N-central'). The week in brief links its sentences by title, so such a row is
    # titled by its terms, which are one per id.
    taken = {}
    for s in stories.values():
        taken.setdefault(s['title'], []).append(s['id'])
    for s in stories.values():
        if s.get('ai_terms') and (len(s.get('ai_titles') or ()) > 1 or len(taken[s['title']]) > 1):
            s['title'] = ', '.join(s['ai_terms'])
        s.pop('ai_titles', None)
    for sid, s in stories.items():
        s['sources'] = sorted({i['source'] for i in s['items']})
        latest = max(s['items'], key=lambda i: (i['issue'], -s['items'].index(i)))
        s['latest'] = {k: latest[k] for k in ('source', 'date', 'title', 'link')}
        # the second read's doubt on the headline, which the single item's row keeps
        # (2026-11-18: the Docker Hub keys study lost it on the weekly page)
        s['latest']['read'] = next((n for n in latest.get('notes') or [] if n.startswith(READ_PREFIX)), '')
        s['strip'] = [{'date': dt, 'n': s['days'].get(dt, 0), 'issue': dt in issues, 'later': dt > newest}
                      for dt in dates]
        s['anchor'] = '%s.html#%s' % (s['last'], sid) if s['story'] else ''
        # New: the story's first issue is this week's; one already in an earlier issue is not
        s['new'] = s['story'] and sid not in before
        target = lanes[lane_of[sid]]
        # a story in a lane group (Supply chain) is tagged with it: the weekly page shows
        # the group as a chip among its lane's cards, not under a heading of its own
        s['group'] = (target['key'], target['name']) if target.get('group_of') in lanes else None
        (target['rows'] if len(s['items']) > 1 else target['compact']).append(s)
    for ln in lanes.values():
        ln['rows'], ln['compact'] = coverage_sorted(ln['rows']), week_sorted(one_row_per_article(ln['compact']))
    busiest = sorted((s for s in stories.values() if s['story'] and len(s['sources']) > 1),
                     key=lambda s: (-len(s['sources']), s['title']))[:BUSIEST]
    # the brief saved with the newest issue of the week, drafted over the week to that day
    brief = next((issues[dt]['week_brief'] for dt in reversed(present) if issues[dt].get('week_brief')), None)
    first, last = (datetime.strptime(x, '%Y-%m-%d') for x in (dates[0], dates[-1]))
    return {
        'start': dates[0], 'end': end, 'dates': dates, 'issues': present, 'newest': newest,
        'nav': week_nav(date, have),
        'kicker': 'WEEK OF %s TO %s' % (first.strftime('%a %d %b').upper(), last.strftime('%a %d %b %Y').upper()),
        'lanes': [lanes[k] for k, _, _ in order],
        'kev': sorted(kev.values(), key=lambda r: (r['added'], r['cve']), reverse=True),
        'busiest': [{'title': s['title'], 'sources': len(s['sources']), 'anchor': s['anchor']} for s in busiest],
        'stories': {s['title']: ('w-' + s['id'], len(s['sources'])) for s in stories.values()
                    if s['story'] and len(s['items']) > 1},
        'brief': brief,
    }


def strip_html(s):
    """The seven day squares, Sunday to Saturday. A lit square holds that day's item
    count and opens the story in that day's issue (2026-11-02: it replaced the 'Open in
    the ... issue' link); an empty one shows a faint weekday letter, dashed when that day
    has no issue and dotted when the day is still to come."""
    cells = []
    for c in s['strip']:
        letter = 'SMTWTFS'[(datetime.strptime(c['date'], '%Y-%m-%d').weekday() + 1) % 7]
        if c.get('later'):
            cls, label = 'day later', '%s: still to come' % day_short(c['date'])
        elif not c['issue']:
            cls, label = 'day none', '%s: no issue' % day_short(c['date'])
        else:
            cls = 'day on' if c['n'] else 'day'
            label = '%s: %d item%s' % (day_short(c['date']), c['n'], '' if c['n'] == 1 else 's')
        if c['n']:
            href = '%s.html' % c['date'] + ('#%s' % s['id'] if s.get('story') else '')
            cells.append('<a class="%s" href="%s" title="%s, open that issue" aria-label="%s, open that issue">%d</a>'
                         % (cls, e(href), e(label), e(label), c['n']))
        else:
            cells.append('<span class="%s" title="%s" aria-label="%s"><span class="dl" aria-hidden="true">%s</span>'
                         '</span>' % (cls, e(label), e(label), letter))
    return '<div class="strip">%s</div>' % ''.join(cells)


# how a link card was joined (digest.link_cards): the weekly chip's hover text and words
LINK_CHIPS = {'link': ("An outlet's article links to this report", 'Linked to source'),
              'name': ("An outlet's article names this report's team and its headline words", 'Matched on names')}


def grouping_chips(ai_terms, link_how):
    """The chip saying how a story was put together, for the weekly row and the public
    daily card: 'Grouped by AI' with its terms on hover, or a link card's chip."""
    # the weekly row has no terms line, so this is its only sign of an AI grouping (UI
    # review, 2026-11-19)
    out = ('<span class="chip mono" title="Grouped by AI on shared terms: %s">Grouped by AI</span>'
           % e(', '.join(ai_terms)) if ai_terms else '')
    # a link card: told apart from an AI row by its words and its dashed edge, not by
    # color (the analyst is red-green color blind)
    if link_how in LINK_CHIPS:
        out += '<span class="chip link mono" title="%s">%s</span>' % tuple(e(x) for x in LINK_CHIPS[link_how])
    return out


def weekly_row(s):
    """A story's weekly card, up to three across: title with a New tag when the story
    opened this week, the same KEV and id chips as its daily card with its group's tag
    beside the KEV chip, the latest headline, then the day squares, which open each
    day's issue, and totals at the foot. A lane with fewer than three cards shares its
    width among them, and a lane's only card lays the squares beside the text, since a
    lone third-width card left the rest of the row empty (the analyst, 2026-11-02). For
    a CVE with a report (published, or with the private layer on): the teal report chip
    and the Exploitation Status line under the chips, as on the daily card."""
    new = '<span class="newtag">New</span>' if s.get('new') else ''
    fp = s.get('first_post')
    # a researcher's post that came before any outlet, as on the daily card (the analyst,
    # 2026-11-12: the line stays with the story)
    first = ('<p class="latest"><span class="meta">Before the outlets</span>%s</p>' % link(fp['text'], fp['link'])
             if fp else '')
    posts = len(s.get('posts') or [])
    counts = '%d items · %d sources' % (len(s['items']), len(s['sources'])) + (
        ' · %d post%s' % (posts, '' if posts == 1 else 's') if posts else '')
    return ('<article class="wrow" id="w-%s"><div class="wmain"><div class="whead"><h3>%s</h3>%s</div>'
            '<div class="chips">%s</div>%s'
            '<p class="latest"><span class="meta">Latest · %s · %s</span>%s</p>%s</div>'
            '<div class="wside">%s<span class="counts mono">%s</span></div></article>' % (
                e(s['id']), e(s['title']), new, ''.join(id_chips(s['kev'], s['ids'], s.get('group'))) +
                grouping_chips(s.get('ai_terms'), s.get('link_how')),
                status_line(s['ids']),
                e(s['latest']['source']), e(s['latest']['date']),
                # a link row's title is the report's headline, so when the report is also
                # the latest item its link gets short words instead of the headline again
                # (UI review, 2026-11-20: a long headline twice made the row twice as tall)
                link('Open the report' if s.get('link_how') and s['latest']['title'] == s['title']
                     else s['latest']['title'], s['latest']['link']),
                first, strip_html(s), e(counts)))


def brief_section(w):
    """Week in brief: the cited AI sentences on the most-covered stories, each led by its
    story's title, linked to its card, with its source count. It took in So hot right
    now's list on 2026-11-02, since both named the same stories; with no brief saved
    (no AI key) the list stands in."""
    text = ai_summary(w['brief'], bullets=True, stories=w.get('stories'), dated=True) if w.get('brief') else ''
    if not text and not w['busiest']:
        return ''
    if not text:
        text = '<ol class="busy">%s</ol>' % ''.join('<li>%s, %d sources</li>' % (
            '<a href="#%s">%s</a>' % (e(w['stories'][b['title']][0]), e(b['title']))
            if b['title'] in w.get('stories', {}) else e(b['title']), b['sources']) for b in w['busiest'])
    return '<section class="panel brief"><h2 class="display">Week in brief</h2><p>%s</p>%s</section>' % (
        BRIEF_NOTE, text)


def render_weekly(w):
    lanes = fold_groups(w['lanes'])
    pills = ''.join('<a class="pill" data-lane="w-%s" href="#w-%s" style="background:var(--%s-bg);color:var(--%s)">%s '
                    '<span class="n">%d</span></a>' % (e(ln['key']), e(ln['key']), ln['key'], ln['key'], e(ln['name']),
                                                      len(ln['rows']) + len(ln['compact']))
                    for ln in lanes)
    note = ('Most sources first, then most posts: coverage, not a priority. Day squares count items, %s to %s.'
            % (day_short(w['dates'][0]), day_short(w['dates'][-1])))
    contents = toc(toc_rows(nest(lanes), lambda ln: len(ln['rows']) + len(ln['compact']), 'w-'), note)

    def single(s):
        # 'KEV' without its date, like the chip and the daily row (2026-11-01)
        meta = '<span class="meta mono">%s</span>' % e(' · '.join((['KEV'] if s['kev'] else [])
                                                                   + (s['ids'] or [NO_ID_ITEM])))
        if s.get('group'):
            meta = '<span class="chips">%s%s</span>' % (group_chip(*s['group']), meta)
        read = s['latest'].get('read')
        note = '<span class="note">%s</span>' % e(read) if read else ''
        return '<li><span class="src"><strong>%s</strong><br>%s</span><span class="head">%s%s%s</span></li>' % (
            e(s['latest']['source']), e(s['latest']['date']), link(s['latest']['title'], s['latest']['link']),
            note, meta)

    sections = []
    for ln in lanes:
        n = len(ln['rows']) + len(ln['compact'])
        out = ['<section class="lane" id="w-%s"><div class="lane-head"><span class="swatch" aria-hidden="true" '
               'style="background:var(--%s)"></span><h2 class="display">%s</h2><span class="count mono">%d</span>'
               '</div>' % (e(ln['key']), ln['key'], e(ln['name']), n)]
        if ln['rows']:
            out.append('<div class="wgrid">%s</div>' % ''.join(weekly_row(s) for s in ln['rows']))
        if ln['compact']:
            out.append('<div class="box"><h3>%s</h3><ul class="rows">%s</ul></div>' % (
                SINGLES, ''.join(single(s) for s in ln['compact'])))
        if not n:
            out.append('<p class="empty">Nothing in this lane this week.</p>')
        out.append('</section>')
        sections.append('\n'.join(out))
    none = sum(1 for r in w['kev'] if not r['covered'])
    # with no entry yet the panel still says so: early in a week the side column is
    # otherwise empty, since So hot right now moved into the week in brief
    kev = ('<section class="panel"><h2 class="display">Added to CISA KEV this week</h2><p>No entries added this '
           'week%s.</p></section>' % (' yet' if any(dt > w['newest'] for dt in w['dates']) else ''))
    if w['kev']:
        lis = ''.join(
            '<li class="kev-row"><span class="top mono"><span>%s · %s</span>%s</span><span><strong>%s</strong>, %s'
            '</span></li>' % (e(r['date']), e(r['cve']),
                              '<a class="covered" href="%s.html#%s">in a story</a>' % (e(r['issue']), e(r['story']))
                              if r['covered'] and r.get('story') and r.get('issue') else
                              MODULE_STATE if r.get('via') == 'module' else
                              ROLLUP_STATE if r.get('via') == 'rollup' else
                              '<span class="covered">in a story</span>' if r['covered'] else
                              '<span class="uncovered">no coverage</span>', e(r['product']), e(r['name']))
            for r in w['kev'])
        kev = ('<section class="panel"><h2 class="display">Added to CISA KEV this week</h2><p>%d %s. %s</p>'
               '<ul>%s</ul></section>' % (len(w['kev']), 'entry' if len(w['kev']) == 1 else 'entries',
                                          'All have coverage in these sources.' if not none else
                                          '%d %s no coverage in these sources.' % (none, 'has' if none == 1 else 'have'),
                                          lis))
    missing = [day_short(dt) for dt in w['dates'] if dt not in w['issues'] and dt <= w['newest']]
    foot = ('<footer><div class="wrap"><span><strong>About this week</strong></span><span>Built from %d daily '
            'issue%s%s.</span><span>Day squares count the items new in each day\'s issue.</span>'
            '<a href="index.html">All issues</a></div></footer>' % (
                len(w['issues']), '' if len(w['issues']) == 1 else 's',
                ' (no issue on %s)' % ', '.join(missing) if missing else ''))
    body = [header(w['kicker'], 'A week of vulnerability and exploitation stories, Sunday to Saturday, with each '
                                'day\'s coverage.', 'weekly', '%s.html' % w['end'] if w['issues'] else None, None,
                   w.get('nav')),
            '<nav class="lanes wrap" aria-label="Lanes">%s<span class="meta">%s</span></nav>' % (pills, e(note)),
            '<div class="layout wrap">%s<main>%s%s</main><aside>%s%s</aside></div>' % (
                contents, brief_section(w), '\n'.join(sections), report_panel(on=w.get('newest')), kev),
            foot]
    return page('%s, week of %s' % (TITLE, w['start']), '\n'.join(body),
                'Weekly issue of vulnerability and exploitation stories, week of %s.' % w['start'], LANE_SCRIPT)
