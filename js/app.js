import {
  CURRENT_DAY,
  DATA_NOTICE,
  NAV_ITEMS,
  demoHealth,
  kpiCards,
  sampleEvents,
  severityBreakdown,
} from "./data.js";
import { FEED_INTERVAL_MS, generateEvent, pushEvent, seededRandom } from "./feed.js";
import { chartInsight, severityDonut, topSeverity, typeBreakdown } from "./charts.js";
import { SAMPLE_LOG, escapeHtml, parseLogs, summariseLogs } from "./logs.js";
import {
  DETECTOR_RULES,
  SAMPLE_DETECTOR_EVENTS,
  runDetectors,
  summariseDetectors,
} from "./detectors.js";
import { aggregateIps, summariseIps } from "./ips.js";
import { checkPassword } from "./password.js";
import { EXAMPLE_URLS, checkUrl } from "./phishing.js";
import { SAMPLE_TARGETS, checkHeaders } from "./headers.js";
import {
  INCIDENT_STATUSES,
  SAMPLE_INCIDENTS,
  analystNextStep,
  filterIncidents,
  incidentsFromAlerts,
  isOverdue,
  nextStatuses,
  sortIncidents,
  summariseIncidents,
  transitionIncident,
} from "./incidents.js";

document.querySelector("#data-notice").textContent = `⚠ ${DATA_NOTICE}`;

// Sidebar navigation: sections that are not built yet carry an honest
// "Day N" badge rather than linking to a fake page.
const nav = document.querySelector("#nav");
nav.innerHTML = NAV_ITEMS.map((item) => {
  const soon = item.day > CURRENT_DAY ? `<span class="soon">Day ${item.day}</span>` : "";
  const active = item.id === "overview" ? ' class="active" aria-current="page"' : "";
  return `<li><a href="${item.href}" data-nav="${item.id}"${active}><span>${item.label}</span>${soon}</a></li>`;
}).join("");

nav.addEventListener("click", (event) => {
  const link = event.target.closest("a[data-nav]");
  if (!link) return;
  for (const other of nav.querySelectorAll("a")) {
    other.classList.toggle("active", other === link);
    if (other === link) other.setAttribute("aria-current", "page");
    else other.removeAttribute("aria-current");
  }
});

// Demo system health panel (static — invented status values)
document.querySelector("#health-list").innerHTML = demoHealth
  .map(
    (item) => `<li>
      <span><span class="dot dot-${item.tone}" aria-hidden="true"></span>${item.name}</span>
      <span class="state">${item.state}</span>
    </li>`,
  )
  .join("");

// --- Day 3: simulated live threat feed ---
// One shared event list drives the KPI cards, severity mix and feed table,
// so the whole dashboard moves together as simulated events stream in.
let events = [...sampleEvents].reverse();
let sequence = sampleEvents.length;
let paused = false;
const random = seededRandom(Date.now() % 100000);

const kpisEl = document.querySelector("#kpis");
const severityEl = document.querySelector("#severity-bars");
const eventsEl = document.querySelector("#events");
const countEl = document.querySelector("#feed-count");
const statusEl = document.querySelector("#feed-status");
const toggleBtn = document.querySelector("#feed-toggle");
const liveDot = document.querySelector("#live-dot");
const typeChartEl = document.querySelector("#type-chart");
const donutEl = document.querySelector("#severity-donut");
const legendEl = document.querySelector("#donut-legend");
const insightEl = document.querySelector("#chart-insight");

// --- Day 4: threat charts by type & severity ---
// Hand-rolled bars + SVG donut (no chart library). Every value comes
// from the same simulated event list as the feed, so the charts move
// as events stream in. Text labels sit beside every visual value, so
// nothing is conveyed by colour alone.
function renderCharts() {
  const rows = typeBreakdown(events);
  typeChartEl.innerHTML = rows.length
    ? rows
        .map(
          (row) => `<div class="type-row">
            <span class="type-name">${row.type}</span>
            <span class="bar" role="img" aria-label="${row.type}: ${row.count} events, ${row.percent} percent, highest severity ${row.topSeverity}">
              <span class="bar-${row.topSeverity}" style="width:${row.barPercent}%"></span>
            </span>
            <span class="count">${row.count} · ${row.percent}%</span>
          </div>`,
        )
        .join("")
    : `<p class="muted">No simulated events yet — charts will appear as the feed streams.</p>`;

  const segments = severityDonut(events);
  const top = topSeverity(events);
  const summary = segments
    .filter((segment) => segment.count > 0)
    .map((segment) => `${segment.severity} ${segment.count} (${segment.percent}%)`)
    .join(", ");
  donutEl.innerHTML = `<svg class="donut" viewBox="0 0 42 42" role="img" aria-label="Severity donut: ${summary || "no events"}">
      <circle class="donut-track" cx="21" cy="21" r="15.915" pathLength="100"></circle>
      ${segments
        .filter((segment) => segment.dash > 0)
        .map(
          (segment) =>
            `<circle class="donut-seg donut-${segment.severity}" cx="21" cy="21" r="15.915" pathLength="100" stroke-dasharray="${segment.dash} ${100 - segment.dash}" stroke-dashoffset="${segment.offset}"></circle>`,
        )
        .join("")}
      <text class="donut-total" x="21" y="20.5" text-anchor="middle">${events.length}</text>
      <text class="donut-caption" x="21" y="25" text-anchor="middle">${top ? `top: ${top}` : "simulated"}</text>
    </svg>`;

  legendEl.innerHTML = segments
    .map(
      (segment) => `<li>
        <span><span class="dot dot-sev-${segment.severity}" aria-hidden="true"></span><span class="severity severity-${segment.severity}">${segment.severity}</span></span>
        <span class="count">${segment.count} · ${segment.percent}%</span>
      </li>`,
    )
    .join("");

  const insight = chartInsight(events);
  insightEl.textContent = insight
    ? `Analyst note (simulated): “${insight.busiestType}” is the busiest type with ${insight.busiestCount} of ${insight.total} events (${insight.busiestPercent}%). High + critical make up ${insight.urgentPercent}% — triage those first.`
    : "Analyst note: feed is empty, so there is nothing to chart yet.";
}

function render(newestId = null) {
  kpisEl.innerHTML = kpiCards(events)
    .map(
      (kpi) => `<article class="kpi">
        <div class="value">${kpi.value}</div>
        <div class="label">${kpi.label}</div>
        <p class="hint">${kpi.hint}</p>
      </article>`,
    )
    .join("");

  severityEl.innerHTML = severityBreakdown(events)
    .map(
      (row) => `<div class="severity-row">
        <span class="name severity severity-${row.severity}">${row.severity}</span>
        <span class="bar" role="img" aria-label="${row.severity}: ${row.count} events, ${row.percent} percent">
          <span class="bar-${row.severity}" style="width:${row.percent}%"></span>
        </span>
        <span class="count">${row.count} · ${row.percent}%</span>
      </div>`,
    )
    .join("");

  eventsEl.innerHTML = events.length
    ? events
        .map(
          (event) => `<tr${event.id === newestId ? ' class="feed-new"' : ""}>
            <td>${event.id}</td>
            <td>${event.time}</td>
            <td>${event.type}</td>
            <td class="severity severity-${event.severity}">${event.severity}</td>
            <td>${event.source}</td>
            <td class="status">${event.status}</td>
          </tr>`,
        )
        .join("")
    : `<tr><td colspan="6" class="muted">Feed cleared — new simulated events will appear here.</td></tr>`;

  countEl.textContent = `Showing ${events.length} simulated event${events.length === 1 ? "" : "s"}.`;

  renderCharts();
  if (ipsMode === "feed") renderIps(events, "Live simulated feed");
}

function tick() {
  if (paused || document.hidden) return;
  sequence += 1;
  const event = generateEvent(sequence, random);
  events = pushEvent(events, event);
  render(event.id);
  statusEl.textContent = `New simulated ${event.severity} event: ${event.type}.`;
}

toggleBtn.addEventListener("click", () => {
  paused = !paused;
  toggleBtn.textContent = paused ? "Resume feed" : "Pause feed";
  toggleBtn.setAttribute("aria-pressed", String(paused));
  liveDot.classList.toggle("paused", paused);
  statusEl.textContent = paused ? "Simulated feed paused." : "Simulated feed resumed.";
});

document.querySelector("#feed-clear").addEventListener("click", () => {
  events = [];
  render();
  statusEl.textContent = "Simulated feed cleared.";
});

render();
setInterval(tick, FEED_INTERVAL_MS);

// --- Day 5: log analyser ---
// Pasted logs are parsed locally only. Every user-supplied value is
// escaped before it reaches innerHTML, so a log line containing markup
// is shown as text, never executed.
const logsInput = document.querySelector("#logs-input");
const logsSummary = document.querySelector("#logs-summary");
const logsResults = document.querySelector("#logs-results");

function analyseLogs() {
  const result = parseLogs(logsInput.value);
  const summary = summariseLogs(result.events);
  if (!result.events.length) {
    logsSummary.textContent = "No log lines yet — paste some lines or load the simulated sample.";
    logsResults.innerHTML = `<tr><td colspan="7" class="muted">Nothing analysed yet.</td></tr>`;
    return;
  }
  const top = summary.topIps.length
    ? ` Busiest source: ${summary.topIps[0].ip} (${summary.topIps[0].count} lines).`
    : "";
  logsSummary.innerHTML =
    `${summary.total} line${summary.total === 1 ? "" : "s"} parsed · ` +
    `${summary.flagged} high-severity · ${summary.authFailures} auth failures · ` +
    `${summary.notFound} not-found · ${result.unparsed} unparsed.` +
    escapeHtml(top) +
    (result.truncated ? ` <span class="muted">Input capped at ${result.maxLines} lines.</span>` : "");
  logsResults.innerHTML = result.events
    .map(
      (event) => `<tr>
        <td>${event.line}</td>
        <td>${escapeHtml(event.ip)}</td>
        <td class="event-cell">${escapeHtml(event.event)}</td>
        <td>${event.status ?? "—"}</td>
        <td>${escapeHtml(event.category)}</td>
        <td class="severity severity-${event.severity}">${event.severity}</td>
        <td>${escapeHtml(event.reason)}</td>
      </tr>`,
    )
    .join("");
}

document.querySelector("#logs-analyse").addEventListener("click", analyseLogs);
document.querySelector("#logs-sample").addEventListener("click", () => {
  logsInput.value = SAMPLE_LOG;
  analyseLogs();
});
document.querySelector("#logs-clear").addEventListener("click", () => {
  logsInput.value = "";
  analyseLogs();
  logsInput.focus();
});

logsInput.value = SAMPLE_LOG;
analyseLogs();

// --- Day 6: detectors (brute force, port scan, 404 probing) ---
// Counting rules over existing events only. Default input is the
// simulated sample; "Run on log input" reuses the Day 5 parser output,
// so pasted logs get the same three checks. All rendered values escaped.
const detectorRulesEl = document.querySelector("#detector-rules");
const detectorsSummary = document.querySelector("#detectors-summary");
const detectorAlertsEl = document.querySelector("#detector-alerts");

detectorRulesEl.innerHTML = DETECTOR_RULES.map(
  (rule) => `<article class="detector-rule">
      <h3>${escapeHtml(rule.label)}</h3>
      <p class="detector-threshold">Fires at ≥ ${rule.threshold} ${escapeHtml(rule.unit)}</p>
      <p>${escapeHtml(rule.description)}</p>
    </article>`,
).join("");

function renderDetectors(events, sourceLabel) {
  const alerts = runDetectors(events);
  const summary = summariseDetectors(alerts);
  detectorsSummary.textContent = alerts.length
    ? `${sourceLabel}: ${summary.total} alert${summary.total === 1 ? "" : "s"} from ${summary.sources} source${summary.sources === 1 ? "" : "s"} (${summary.bySeverity.critical} critical · ${summary.bySeverity.high} high · ${summary.bySeverity.medium} medium).`
    : `${sourceLabel}: no detector fired — nothing crossed a threshold.`;
  detectorAlertsEl.innerHTML = alerts.length
    ? alerts
        .map(
          (alert) => `<article class="detector-alert detector-alert-${alert.severity}">
              <div class="detector-alert-head">
                <h3>${escapeHtml(alert.type)}</h3>
                <span class="severity severity-${alert.severity}">${alert.severity}</span>
              </div>
              <p>Source <strong>${escapeHtml(alert.source)}</strong> · ${escapeHtml(alert.evidence)}</p>
              <p class="detector-values">Seen: ${alert.distinctValues.map((value) => escapeHtml(value)).join(", ")}</p>
              <p class="muted">Analyst next step: ${escapeHtml(alert.recommendation)}</p>
            </article>`,
        )
        .join("")
    : `<p class="muted">All quiet on this input. Try the simulated sample to see each rule fire once.</p>`;
}

document.querySelector("#detectors-sample").addEventListener("click", () => {
  renderDetectors(SAMPLE_DETECTOR_EVENTS, "Simulated sample");
});
document.querySelector("#detectors-from-logs").addEventListener("click", () => {
  renderDetectors(parseLogs(logsInput.value).events, "Log analyser input");
});

renderDetectors(SAMPLE_DETECTOR_EVENTS, "Simulated sample");

// --- Day 8: suspicious IP table + risk scoring ---
// Same events, grouped by source: the simulated samples by default, the
// live feed (re-scored as events stream in), or the log analyser input.
// Scores come with plain-English reasons; all rendered values escaped.
let ipsMode = "sample";
const ipsSummary = document.querySelector("#ips-summary");
const ipsResults = document.querySelector("#ips-results");

function renderIps(sourceEvents, sourceLabel) {
  const rows = aggregateIps(sourceEvents);
  const summary = summariseIps(rows);
  ipsSummary.textContent = rows.length
    ? `${sourceLabel}: ${summary.sources} source${summary.sources === 1 ? "" : "s"} · ${summary.highOrAbove} high risk or above · riskiest ${summary.top.ip} at ${summary.top.score}/100.`
    : `${sourceLabel}: no sources to score yet.`;
  ipsResults.innerHTML = rows.length
    ? rows
        .map(
          (row, index) => `<tr>
            <td>${index + 1}</td>
            <td><strong>${escapeHtml(row.ip)}</strong></td>
            <td>
              <span class="risk-bar" role="img" aria-label="Risk score ${row.score} out of 100">
                <span class="bar-${row.level}" style="width:${row.score}%"></span>
              </span>
              <span class="risk-score">${row.score}/100</span>
            </td>
            <td class="severity severity-${row.level}">${row.level}</td>
            <td>${row.total}</td>
            <td>${row.reasons.length
              ? `<ul class="risk-reasons">${row.reasons
                  .map((reason) => `<li>${escapeHtml(reason.reason)} <span class="muted">(+${reason.points})</span></li>`)
                  .join("")}</ul>`
              : `<span class="muted">Nothing suspicious — normal-looking traffic.</span>`}</td>
          </tr>`,
        )
        .join("")
    : `<tr><td colspan="6" class="muted">No events yet — load the simulated sample or wait for the feed.</td></tr>`;
}

document.querySelector("#ips-sample").addEventListener("click", () => {
  ipsMode = "sample";
  renderIps([...SAMPLE_DETECTOR_EVENTS, ...sampleEvents], "Simulated sample");
});
document.querySelector("#ips-feed").addEventListener("click", () => {
  ipsMode = "feed";
  renderIps(events, "Live simulated feed");
});
document.querySelector("#ips-from-logs").addEventListener("click", () => {
  ipsMode = "logs";
  renderIps(parseLogs(logsInput.value).events, "Log analyser input");
});

renderIps([...SAMPLE_DETECTOR_EVENTS, ...sampleEvents], "Simulated sample");

// --- Day 9: password strength checker ---
// Local-only: the typed value is passed to checkPassword() in memory
// and rendered back as a score. It is never sent, stored, or logged.
// All rendered text comes from our own fixed strings (escaped anyway);
// the password itself is never echoed into the page.
const passwordInput = document.querySelector("#password-input");
const passwordToggle = document.querySelector("#password-toggle");
const passwordSummary = document.querySelector("#password-summary");
const passwordMeter = document.querySelector("#password-meter");
const passwordMeterFill = document.querySelector("#password-meter-fill");
const passwordChecks = document.querySelector("#password-checks");
const passwordReasons = document.querySelector("#password-reasons");
const passwordTips = document.querySelector("#password-tips");

function renderPassword() {
  const result = checkPassword(passwordInput.value);
  if (!result.length) {
    passwordSummary.textContent = "Nothing typed yet — the check runs locally as you type.";
    passwordMeterFill.style.width = "0%";
    passwordMeterFill.className = "";
    passwordMeter.setAttribute("aria-label", "Password strength meter: nothing typed yet");
    passwordChecks.innerHTML = `<li class="muted">Checks will appear here.</li>`;
    passwordReasons.innerHTML = "";
    passwordTips.innerHTML = result.tips.map((tip) => `<li>${escapeHtml(tip)}</li>`).join("");
    return;
  }
  passwordSummary.textContent =
    `Score ${result.score}/100 — ${result.band} · ${result.length} characters · ` +
    `rough entropy estimate ~${result.entropyBits} bits (educational estimate, not a guarantee).`;
  passwordMeterFill.style.width = `${result.score}%`;
  passwordMeterFill.className = `meter-${result.band.replaceAll(" ", "-")}`;
  passwordMeter.setAttribute(
    "aria-label",
    `Password strength meter: ${result.score} out of 100, ${result.band}`,
  );
  passwordChecks.innerHTML = result.checks
    .map(
      (check) => `<li class="${check.passed ? "check-pass" : "check-fail"}">
        <span aria-hidden="true">${check.passed ? "✓" : "✗"}</span>
        ${escapeHtml(check.label)} <span class="muted">(${escapeHtml(check.detail)})</span>
      </li>`,
    )
    .join("");
  passwordReasons.innerHTML = result.reasons
    .map((reason) => `<li>${escapeHtml(reason)}</li>`)
    .join("");
  passwordTips.innerHTML = result.tips
    .map((tip) => `<li><strong>Tip:</strong> ${escapeHtml(tip)}</li>`)
    .join("");
}

passwordInput.addEventListener("input", renderPassword);
passwordToggle.addEventListener("click", () => {
  const showing = passwordInput.type === "text";
  passwordInput.type = showing ? "password" : "text";
  passwordToggle.textContent = showing ? "Show" : "Hide";
  passwordToggle.setAttribute("aria-pressed", String(!showing));
  passwordInput.focus();
});
document.querySelector("#password-weak").addEventListener("click", () => {
  passwordInput.value = "Password123";
  renderPassword();
});
document.querySelector("#password-strong").addEventListener("click", () => {
  passwordInput.value = "Correct horse battery staple 42!";
  renderPassword();
});
document.querySelector("#password-clear").addEventListener("click", () => {
  passwordInput.value = "";
  renderPassword();
  passwordInput.focus();
});

renderPassword();

// --- Day 10: phishing URL checker ---
// Local-only: the pasted link is handed to checkUrl() as a string and
// read, never fetched, opened, or rendered as a clickable link. Host
// and domain are echoed back as escaped text so the user can see the
// real destination the checker found.
const phishingInput = document.querySelector("#phishing-input");
const phishingSummary = document.querySelector("#phishing-summary");
const phishingMeter = document.querySelector("#phishing-meter");
const phishingMeterFill = document.querySelector("#phishing-meter-fill");
const phishingSignals = document.querySelector("#phishing-signals");
const phishingReasons = document.querySelector("#phishing-reasons");
const phishingTips = document.querySelector("#phishing-tips");

function renderPhishing() {
  const result = checkUrl(phishingInput.value);
  if (result.empty) {
    phishingSummary.textContent = "Nothing pasted yet — the check runs locally as you type, and the link is never opened.";
    phishingMeterFill.style.width = "0%";
    phishingMeterFill.className = "";
    phishingMeter.setAttribute("aria-label", "Phishing risk meter: nothing pasted yet");
    phishingSignals.innerHTML = `<li class="muted">Signals will appear here.</li>`;
    phishingReasons.innerHTML = "";
    phishingTips.innerHTML = result.tips.map((tip) => `<li>${escapeHtml(tip)}</li>`).join("");
    return;
  }
  phishingSummary.textContent = result.valid
    ? `Risk score ${result.score}/100 — ${result.band} · real host: ${result.host} · registrable domain: ${result.domain} (approximation). A low score is not proof of safety.`
    : "That does not parse as a valid URL — treat it as untrustworthy and do not try to open it.";
  phishingMeterFill.style.width = `${result.score}%`;
  phishingMeterFill.className = `risk-${result.band.replaceAll(" ", "-")}`;
  phishingMeter.setAttribute(
    "aria-label",
    `Phishing risk meter: ${result.score} out of 100, ${result.band}`,
  );
  phishingSignals.innerHTML = result.signals.length
    ? result.signals
        .map(
          (signal) => `<li class="check-fail">
            <span aria-hidden="true">⚠</span>
            ${escapeHtml(signal.label)} <span class="muted">(+${signal.points})</span>
          </li>`,
        )
        .join("")
    : `<li class="check-pass"><span aria-hidden="true">✓</span> No known phishing signals spotted <span class="muted">(shape only — sender still matters)</span></li>`;
  phishingReasons.innerHTML = result.reasons
    .map((reason) => `<li>${escapeHtml(reason)}</li>`)
    .join("");
  phishingTips.innerHTML = result.tips
    .map((tip) => `<li><strong>What to do:</strong> ${escapeHtml(tip)}</li>`)
    .join("");
}

phishingInput.addEventListener("input", renderPhishing);
document.querySelector("#phishing-safe").addEventListener("click", () => {
  phishingInput.value = EXAMPLE_URLS.safe;
  renderPhishing();
});
document.querySelector("#phishing-bad").addEventListener("click", () => {
  phishingInput.value = EXAMPLE_URLS.phishing;
  renderPhishing();
});
document.querySelector("#phishing-clear").addEventListener("click", () => {
  phishingInput.value = "";
  renderPhishing();
  phishingInput.focus();
});

renderPhishing();

// --- Day 11: security-header scanner demo ---
// Honest limits: this never scans/fetches/probes any real site. It
// grades pasted header text (scheme unknown) or invented samples
// (scheme known). Pasted text is escaped before rendering.
const headersInput = document.querySelector("#headers-input");
const headersSummary = document.querySelector("#headers-summary");
const headersMeter = document.querySelector("#headers-meter");
const headersMeterFill = document.querySelector("#headers-meter-fill");
const headersChecks = document.querySelector("#headers-checks");
const headersFindings = document.querySelector("#headers-findings");
const headersTips = document.querySelector("#headers-tips");
let headersScheme = "unknown";
let headersSource = "Pasted headers";

function renderHeaders() {
  const result = checkHeaders(headersInput.value, { scheme: headersScheme });
  if (result.empty) {
    headersSummary.textContent = "Nothing pasted yet — load an invented sample or paste response headers. No site is ever contacted.";
    headersMeterFill.style.width = "0%";
    headersMeterFill.className = "";
    headersMeter.setAttribute("aria-label", "Header grade meter: nothing pasted yet");
    headersChecks.innerHTML = `<li class="muted">Checks will appear here.</li>`;
    headersFindings.innerHTML = "";
    headersTips.innerHTML = result.tips.map((tip) => `<li>${escapeHtml(tip)}</li>`).join("");
    return;
  }
  headersSummary.textContent =
    `${headersSource} · grade ${result.score}/100 — ${result.band} · ` +
    `${result.count} header(s) read${result.ignored ? `, ${result.ignored} line(s) ignored` : ""}. ` +
    "Teaching demo over this text only — no real site was scanned.";
  headersMeterFill.style.width = `${result.score}%`;
  headersMeterFill.className = result.score >= 60 ? "meter-strong" : result.score >= 35 ? "meter-fair" : "meter-weak";
  headersMeter.setAttribute("aria-label", `Header grade meter: ${result.score} out of 100, ${result.band}`);
  const icon = { pass: "✓", warn: "⚠", fail: "✗" };
  headersChecks.innerHTML = result.findings
    .map((f) => `<li class="${f.status === "pass" ? "check-pass" : f.status === "fail" ? "check-fail" : "check-warn"}">
        <span aria-hidden="true">${icon[f.status]}</span>
        ${escapeHtml(f.label)} <span class="muted">(${f.points}/${f.max})</span>
      </li>`)
    .join("");
  headersFindings.innerHTML = result.findings
    .map((f) => `<li><strong>${escapeHtml(f.label)}:</strong> ${escapeHtml(f.detail)}${
      f.fix ? `<br /><code class="header-fix">${escapeHtml(f.fix)}</code>` : ""
    }</li>`)
    .join("");
  headersTips.innerHTML = result.tips
    .map((tip) => `<li><strong>Note:</strong> ${escapeHtml(tip)}</li>`)
    .join("");
}

headersInput.addEventListener("input", () => {
  headersScheme = "unknown";
  headersSource = "Pasted headers";
  renderHeaders();
});
for (const key of ["good", "poor"]) {
  document.querySelector(`#headers-${key}`).addEventListener("click", () => {
    headersInput.value = SAMPLE_TARGETS[key].headers;
    headersScheme = SAMPLE_TARGETS[key].scheme;
    headersSource = SAMPLE_TARGETS[key].label;
    renderHeaders();
  });
}
document.querySelector("#headers-clear").addEventListener("click", () => {
  headersInput.value = "";
  headersScheme = "unknown";
  headersSource = "Pasted headers";
  renderHeaders();
  headersInput.focus();
});

renderHeaders();


// --- Day 12: incident list + severity workflow ---
// Simulated incidents only, held in memory in this tab: moving one
// through new -> investigating -> contained -> resolved -> closed
// changes nothing outside this page. All rendered values escaped.
let incidents = SAMPLE_INCIDENTS.map((incident) => ({ ...incident }));
const incidentsSummary = document.querySelector("#incidents-summary");
const incidentsList = document.querySelector("#incidents-list");
const incidentsSeverity = document.querySelector("#incidents-severity");
const incidentsStatus = document.querySelector("#incidents-status");
const incidentsSort = document.querySelector("#incidents-sort");
const incidentsQuery = document.querySelector("#incidents-query");
const statusLabel = Object.fromEntries(
  INCIDENT_STATUSES.map((status) => [status.id, status.label]),
);

function renderIncidents() {
  const summary = summariseIncidents(incidents);
  const visible = sortIncidents(
    filterIncidents(incidents, {
      severity: incidentsSeverity.value,
      status: incidentsStatus.value,
      query: incidentsQuery.value,
    }),
    incidentsSort.value,
  );
  incidentsSummary.textContent =
    `${summary.total} simulated incidents · ${summary.open} open · ` +
    `${summary.bySeverity.critical} critical · ${summary.bySeverity.high} high · ` +
    `${summary.overdue} past demo response target · showing ${visible.length}.`;
  incidentsList.innerHTML = visible.length
    ? visible
        .map((incident) => {
          const moves = nextStatuses(incident.status)
            .map(
              (next) =>
                `<button type="button" data-incident="${escapeHtml(incident.id)}" data-next="${next}">Move to ${statusLabel[next]}</button>`,
            )
            .join("");
          return `<article class="detector-alert detector-alert-${incident.severity}">
              <div class="detector-alert-head">
                <h3>${escapeHtml(incident.id)} · ${escapeHtml(incident.title)}</h3>
                <span class="severity severity-${incident.severity}">${incident.severity}</span>
              </div>
              <p>Status <strong>${statusLabel[incident.status]}</strong> · source ${escapeHtml(incident.source)} · opened ${escapeHtml(incident.opened)} · age ${incident.ageMinutes} min${isOverdue(incident) ? ' · <strong>past demo response target</strong>' : ""}</p>
              <p class="detector-values">Evidence: ${escapeHtml(incident.evidence)}</p>
              <p class="muted">Analyst next step: ${escapeHtml(analystNextStep(incident))}</p>
              <div class="feed-controls">${moves}</div>
            </article>`;
        })
        .join("")
    : `<p class="muted">No simulated incidents match those filters.</p>`;
}

incidentsList.addEventListener("click", (event) => {
  const button = event.target.closest("button[data-incident]");
  if (!button) return;
  incidents = incidents.map((incident) =>
    incident.id === button.dataset.incident
      ? (transitionIncident(incident, button.dataset.next) ?? incident)
      : incident,
  );
  renderIncidents();
});
for (const control of [incidentsSeverity, incidentsStatus, incidentsSort]) {
  control.addEventListener("change", renderIncidents);
}
incidentsQuery.addEventListener("input", renderIncidents);
document.querySelector("#incidents-reset").addEventListener("click", () => {
  incidents = SAMPLE_INCIDENTS.map((incident) => ({ ...incident }));
  renderIncidents();
});
document.querySelector("#incidents-from-detectors").addEventListener("click", () => {
  const fresh = incidentsFromAlerts(runDetectors(SAMPLE_DETECTOR_EVENTS), 2100 + incidents.length);
  incidents = [...fresh, ...incidents];
  renderIncidents();
});

renderIncidents();
