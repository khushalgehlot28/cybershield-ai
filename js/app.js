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
