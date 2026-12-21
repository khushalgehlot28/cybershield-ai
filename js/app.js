import {
  CURRENT_DAY,
  DATA_NOTICE,
  NAV_ITEMS,
  demoHealth,
  kpiCards,
  sampleEvents,
  severityBreakdown,
} from "./data.js";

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

// KPI cards
document.querySelector("#kpis").innerHTML = kpiCards(sampleEvents)
  .map(
    (kpi) => `<article class="kpi">
      <div class="value">${kpi.value}</div>
      <div class="label">${kpi.label}</div>
      <p class="hint">${kpi.hint}</p>
    </article>`,
  )
  .join("");

// Severity mix bars
document.querySelector("#severity-bars").innerHTML = severityBreakdown(sampleEvents)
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

// Demo system health panel
document.querySelector("#health-list").innerHTML = demoHealth
  .map(
    (item) => `<li>
      <span><span class="dot dot-${item.tone}" aria-hidden="true"></span>${item.name}</span>
      <span class="state">${item.state}</span>
    </li>`,
  )
  .join("");

// Sample events table (streaming simulated feed arrives Day 3)
document.querySelector("#events").innerHTML = sampleEvents
  .map(
    (event) => `<tr>
      <td>${event.id}</td>
      <td>${event.time}</td>
      <td>${event.type}</td>
      <td class="severity severity-${event.severity}">${event.severity}</td>
      <td>${event.source}</td>
      <td class="status">${event.status}</td>
    </tr>`,
  )
  .join("");
