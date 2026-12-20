import { DATA_NOTICE, sampleEvents, summariseEvents } from "./data.js";

document.querySelector("#data-notice").textContent = `⚠ ${DATA_NOTICE}`;

const summary = summariseEvents(sampleEvents);
const kpis = [
  { value: summary.total, label: "Sample events today" },
  { value: summary.open, label: "Open / being watched" },
  { value: summary.bySeverity.critical + summary.bySeverity.high, label: "High + critical" },
  { value: summary.riskScore, label: "Demo risk score (weighted)" },
];

document.querySelector("#kpis").innerHTML = kpis
  .map(
    (kpi) => `<article class="kpi"><div class="value">${kpi.value}</div><div class="label">${kpi.label}</div></article>`,
  )
  .join("");

document.querySelector("#events").innerHTML = sampleEvents
  .map(
    (event) => `<tr>
      <td>${event.id}</td>
      <td>${event.time}</td>
      <td>${event.type}</td>
      <td class="severity severity-${event.severity}">${event.severity}</td>
      <td>${event.source}</td>
      <td>${event.status}</td>
    </tr>`,
  )
  .join("");
