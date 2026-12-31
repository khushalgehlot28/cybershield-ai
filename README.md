# CyberShield AI — Security Operations Dashboard

![CyberShield AI cover](assets/cover.svg)

A defensive-security **mini SOC (Security Operations Centre) dashboard**, built in public
over a 30-day GitHub streak (20 Dec 2026 – 18 Jan 2027), one meaningful commit a day.

**Live demo:** https://cybershield-ai-khushalkggehlot-8720.vercel.app
(deployed Day 7, 26 Dec 2026 — simulated data only, see the note below)

> **Honest data note:** everything shown is **simulated sample data** for learning.
> There are no real attacks, no real logs, and no real network traffic. Sample source
> addresses use reserved documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`,
> `203.0.113.0/24`). This is a defensive-security project only.

## What it is

A frontend dashboard that practises how a SOC analyst's screen works: security events,
severities, suspicious sources, risk scoring, log analysis, and incident workflow —
with the logic written fresh and explained as it grows, day by day.

## Progress

### Day 12 — Incident list + severity workflow

- **Simulated incidents only, stated plainly on the page:** invented
  titles and documentation IPs, no real tickets, people, or systems.
  Workflow changes live only in the browser tab — nothing is saved,
  sent, blocked, or changed anywhere real
- Eight sample incidents covering every severity and every honest SOC
  stage (**new → investigating → contained → resolved → closed**),
  each with evidence and one clear **analyst next step**; urgent new
  work is flagged "triage first"
- Workflow rules in pure logic: forward one stage at a time,
  contained/resolved/closed can reopen to investigating on new
  evidence, and **new → closed is refused** — the shortcut a real
  workflow exists to prevent
- Filter by severity / status / search text, sort by priority (open
  critical work first, closed last), age, or workflow stage; counts
  by status and severity plus **overdue flags** against labelled demo
  response targets (critical 60 min, high 4 h, …)
- "Add detector alerts" turns Day 6 detector alerts into fresh
  incidents, so the workflow starts where detection ends. Pure logic
  in `js/incidents.js` (`SAMPLE_INCIDENTS`, `incidentsFromAlerts`,
  `transitionIncident`, `filterIncidents`, `sortIncidents`,
  `summariseIncidents`) covered by `tests/incidents.test.mjs`

### Day 11 — Security-header scanner demo (honest limits)

- **Never scans a real site, stated plainly on the page:** no fetching,
  probing, or contacting any target — a browser cannot read another
  site's response headers anyway. The demo grades header *text* you
  paste, or two invented sample targets (well-configured vs
  poorly-configured, reserved `.example` names), entirely locally
- Eight weighted checks adding to 100: HTTPS + HSTS (including
  max-age quality), Content-Security-Policy (downgraded for
  `'unsafe-inline'` / `'unsafe-eval'` / wildcards), `nosniff`
  content-type protection, clickjacking (X-Frame-Options or CSP
  `frame-ancestors`), Referrer-Policy, Permissions-Policy, cookie
  flags (Secure / HttpOnly / SameSite on every `Set-Cookie`), and
  information-leaking banners (`Server`, `X-Powered-By` versions)
- Every finding shows pass / warn / fail with its points, a
  **plain-English explanation, and a copy-ready fix header line** —
  plus honest notes (headers are seatbelts, not the whole car; roll
  CSP/HSTS out report-only / short max-age first)
- Pure logic in `js/headers.js` (`parseHeaders`, `checkHeaders`,
  `gradeBand`, `SAMPLE_TARGETS`) covered by `tests/headers.test.mjs`

### Day 10 — Phishing URL checker with reasons

- **Local-only by design, stated plainly on the page:** the pasted link is
  only *read* in the browser tab — it is never fetched, opened, visited,
  sent, or stored, and it is never rendered back as a clickable link
- Transparent risk scoring, no black box: plain http, IP-address hosts,
  the “@” trick, punycode/lookalike characters, **brand name-dropping**
  (a brand in a subdomain or path while the registrable domain is someone
  else's — including lookalike spellings like `paypa1`), excessive
  subdomains, URL shorteners, throwaway TLDs, urgency keywords
  (verify / suspended / claim…), hyphen-stuffed hosts, unusual ports,
  very long or heavily encoded URLs, open redirects, and secrets asked
  for in the link each add named points
- Every result shows a 0–100 risk score with a band (looks okay → likely
  phishing), the real host and approximate registrable domain, the
  signals found, and **plain-English reasons plus what-to-do tips** —
  with the honest limit stated: a low score reads the link's shape only
  and is not proof of safety
- Invented safe/phishing-style examples to try (reserved `.example`
  domain). Pure logic in `js/phishing.js` (`checkUrl`, `riskBand`,
  `registrableDomain`) covered by `tests/phishing.test.mjs`

### Day 9 — Password strength checker

- **Local-only by design, stated plainly on the page:** the password is
  checked in the browser tab and is never sent anywhere or stored —
  nothing is uploaded, saved, or logged (the UI still advises testing
  a password *like* yours, not one you actually use)
- Transparent scoring, no black box: length (weighted most) and
  character variety (lower / upper / digits / symbols / spaces) add
  points; common passwords (including leetspeak like `p@ssw0rd`),
  keyboard/alphabet/number runs, repeated characters or chunks, and
  year-like numbers take them away — common passwords are capped at
  10/100 no matter what is added around them
- Every result shows a 0–100 score with a band (very weak → very
  strong), a rough **entropy-style estimate in bits** (labelled an
  educational estimate, not a guarantee), a pass/fail checklist, and
  **plain-English reasons and tips** ("It contains the predictable run
  qwert…", "Aim for 12+ characters…")
- Show/hide toggle, clear button, and invented weak/strong examples
  to try. Pure logic in `js/password.js` (`checkPassword`,
  `characterClasses`, `estimateEntropyBits`, `strengthBand`) covered
  by `tests/password.test.mjs`

### Day 8 — Suspicious IP table + risk scoring

- Events grouped by source IP into a ranked table (riskiest first) with a
  **0–100 risk score** per source and a low / medium / high / critical band
- Transparent scoring, no black box: failed logins, distinct ports
  touched, distinct missing paths, suspicious signals (probe paths,
  scanner user-agents, odd sign-ins), severity mix, volume, and open
  investigations each add capped points — and every point is listed next
  to the score as a **plain-English reason** ("7 failed logins (+40)")
- Three sources to score: the combined simulated sample by default
  (documentation IPs only; benign traffic included so the quiet case
  scores 0), the live simulated feed (re-scored as events stream in),
  or whatever is in the Day 5 log analyser
- Nothing is looked up, probed, or contacted — aggregation runs locally
  over events that already exist. Pure logic in `js/ips.js`
  (`aggregateIps`, `riskLevel`, `summariseIps`) covered by
  `tests/ips.test.mjs`, including score-cap and reasons-add-up cases

### Day 7 — Deploy v1 (Vercel)

- First public deployment: **https://cybershield-ai-khushalkggehlot-8720.vercel.app**
  (Vercel project `cybershield-ai`, team `khushalkggehlot-8720`, SSO /
  Vercel Authentication off, production target)
- Verified live after deploying: the page loads with the real dashboard
  content (severity mix, threat charts, simulated feed, log analyser,
  detectors, roadmap) — not a login wall or an error page
- The live URL is also in the page header badge and exported as
  `LIVE_URL` from `js/data.js` (covered by `tests/layout.test.mjs`)
- Still honest by design: the deployed demo shows simulated sample data
  only, exactly like the local version

### Day 6 — Detectors (brute force, port scan, 404 probing)

- Three defensive counting rules over events that already exist —
  nothing probes or scans a real system:
  - **Brute force:** ≥ 5 auth failures from one source
  - **Port scan:** ≥ 6 *distinct* ports touched by one source
    (repeat visits to one port do not count)
  - **404 probing:** ≥ 5 *distinct* missing paths from one source
    (the same missing file repeatedly does not count)
- Each alert shows source, evidence count vs threshold, the distinct
  values seen (ports / paths), a severity that escalates the further
  past the threshold the evidence goes, and an analyst next step
- Runs on a simulated sample by default (documentation IPs, benign
  traffic included so the quiet case is visible) or, with one click,
  on whatever is in the Day 5 log analyser — the same parsed events,
  the same rules
- Pure logic in `js/detectors.js` (`detectBruteForce`, `detectPortScan`,
  `detectNotFoundProbing`, `runDetectors`, `summariseDetectors`)
  covered by `tests/detectors.test.mjs`, including threshold-boundary
  and distinct-vs-repeat cases

### Day 5 — Log analyser

- Paste log lines and parse them into events: Apache combined format
  (`IP - - [time] "METHOD path HTTP/1.1" status … "user-agent"`) and
  simple ISO-time lines (`2026-12-24T09:20:05Z WARN auth failed login ip=…`)
- Defensive classification with a plain-English reason per line:
  suspicious path probes (`/.env`, `/wp-login`, …), scanner user-agents,
  auth failures (401/403), 404s, server errors, successes and redirects;
  unrecognised lines are labelled "Unparsed", never silently dropped
- Summary line (lines parsed, high-severity count, auth failures,
  not-found, unparsed, busiest source) and a results table
- Privacy/safety by design: parsing runs **locally in the browser** —
  nothing is uploaded; input is capped at 500 lines and every pasted
  value is HTML-escaped before rendering, so log markup cannot inject
  script into the page. The preloaded sample is simulated with
  documentation IPs only — do not paste real secrets
- Pure logic in `js/logs.js` (`parseLogLine`, `parseLogs`,
  `summariseLogs`, `escapeHtml`) covered by `tests/logs.test.mjs`

### Day 4 — Threat charts by type & severity

- Events-by-type horizontal bars (busiest first), coloured by the most
  serious severity seen for that type, with count + percent labels
- Events-by-severity SVG donut with legend and centre total — hand-rolled,
  no chart library, so the page stays dependency-light
- Charts read the same simulated event list as the Day 3 feed, so they
  update live as events stream in; an “analyst note” line summarises the
  busiest type and the high + critical share in plain English
- Aggregation logic is pure and unit-tested in `js/charts.js`
  (`typeBreakdown`, `severityDonut`, `chartInsight`) via
  `tests/charts.test.mjs`; values are never conveyed by colour alone

### Day 3 — Simulated live threat feed

- Streaming feed: a new invented security event arrives every ~2.8 seconds,
  newest first, capped at 14 rows so the tab never grows without bound
- Pause/resume and clear controls; KPI cards and the severity mix update
  live from the same event list
- Honest by construction: events are generated in the browser from
  defensive-detection templates (`js/feed.js`), use reserved documentation
  IP ranges only, and are labelled simulated — no real traffic, no network
  calls, nothing offensive
- Seeded PRNG (`seededRandom`) makes the generator deterministic in tests;
  `tests/feed.test.mjs` covers determinism, documentation-IP-only sources,
  known severities, ordering and the cap

### Day 2 — SOC layout

- Sidebar navigation (Overview, Severity mix, Threat feed, Threat charts,
  Log analyser, Detectors, Incidents, Roadmap) — sections that are not built
  yet carry an honest “Day N” badge instead of linking to a fake page
- Richer KPI cards with hints, derived from the sample events by `kpiCards()`
- Dark SOC panels: severity-mix bars (count + percent per severity) and a
  demo system-health panel that labels unbuilt systems as “Not built yet”
- Responsive shell: the sidebar collapses to a top bar on small screens,
  plus a skip link and visible focus states
- Layout logic in `js/data.js` (`NAV_ITEMS`, `severityBreakdown`, `kpiCards`)
  covered by `tests/layout.test.mjs`

### Day 1 — Skeleton

- Repository, README, and brand cover
- Dashboard skeleton: brand header (white/black/`#e50914`, Jakarta + Inter),
  simulated-data notice, KPI cards, sample event table, and the 30-day roadmap
- Sample-data module (`js/data.js`) with a severity-weighted demo risk score
- Tests proving the sample data is labelled simulated and uses documentation IPs only

## 30-day roadmap

| Days | Focus |
| --- | --- |
| 1–6 | Skeleton, SOC layout, simulated threat feed, charts, log analyser, detectors (brute force, port scan, 404 probing) |
| 7 | Deploy v1 to Vercel — live demo link above |
| 8 | Suspicious-IP table + risk scoring with plain-English reasons |
| 9 | Password strength checker — local-only, score + reasons + tips |
| 10 | Phishing-URL checker — local-only, risk score + reasons, URL never opened |
| 11 | Header-scanner demo — sample/pasted headers only, never scans a real site |
| 12 | Incident list + severity workflow — simulated incidents, filter/sort, analyst next step |
| 13–14 | Incident detail timeline, deploy v2 |
| 15–21 | Risk engine, alert rules, search/export, tests, accessibility, performance, deploy v3 |
| 22–30 | Screenshots, CI, security hardening, portfolio launch, final v1.0 release |

## Run it locally

No build step and no dependencies — it is plain HTML, CSS, and JavaScript modules.

```bash
# from this folder, serve it with any static server, e.g.
python3 -m http.server 8000
# then open http://localhost:8000
```

Opening `index.html` directly also works in most browsers, but a local server is
recommended because the page uses JavaScript modules.

## Run the tests

```bash
node --test "tests/*.test.mjs"
```

## Tech

HTML5 · CSS3 · JavaScript (ES modules) · Node's built-in test runner

## Author

**Khushal Gehlot** — MCA student and frontend developer building towards
frontend / full-stack / security-aware software roles.
GitHub: [github.com/khushalgehlot28](https://github.com/khushalgehlot28)

## Licence

MIT — see [LICENSE](LICENSE).
