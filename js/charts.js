// CyberShield AI — Day 4: threat charts by type and severity.
//
// Pure aggregation logic for the charts panel. It only ever counts the
// simulated events already on the dashboard (sample + Day 3 feed) — no
// real traffic, no network calls, nothing offensive. Keeping the maths
// here, separate from the DOM, means it is unit-testable in Node.

export const SEVERITY_ORDER = ["critical", "high", "medium", "low"];

const SEVERITY_RANK = { low: 1, medium: 2, high: 3, critical: 4 };

function emptyBySeverity() {
  return { low: 0, medium: 0, high: 0, critical: 0 };
}

function percent(count, total) {
  return total === 0 ? 0 : Math.round((count / total) * 100);
}

// Events grouped by type, busiest first (ties broken alphabetically so
// the chart order is stable as the feed streams). Each row also carries
// its severity split and the most serious severity seen for that type,
// which is what colours the bar — a SOC analyst scans for red first.
export function typeBreakdown(events) {
  const groups = new Map();
  for (const event of events) {
    if (!groups.has(event.type)) {
      groups.set(event.type, { type: event.type, count: 0, bySeverity: emptyBySeverity() });
    }
    const group = groups.get(event.type);
    group.count += 1;
    if (event.severity in group.bySeverity) group.bySeverity[event.severity] += 1;
  }

  return [...groups.values()]
    .map((group) => ({
      ...group,
      percent: percent(group.count, events.length),
      // Bar length is relative to the busiest type, filled in below.
      barPercent: 0,
      topSeverity:
        SEVERITY_ORDER.find((severity) => group.bySeverity[severity] > 0) ?? "low",
      urgent: group.bySeverity.critical + group.bySeverity.high,
    }))
    .sort((a, b) => b.count - a.count || a.type.localeCompare(b.type))
    .map((group, _index, rows) => ({
      ...group,
      barPercent: rows[0].count === 0 ? 0 : Math.round((group.count / rows[0].count) * 100),
    }));
}

// Donut segments by severity for an SVG circle using stroke-dasharray
// with pathLength=100, so each segment is simply its percent of the
// circle. `offset` is where the segment starts (negative, as SVG
// dash offsets run backwards), letting app.js render without maths.
export function severityDonut(events) {
  const bySeverity = emptyBySeverity();
  for (const event of events) {
    if (event.severity in bySeverity) bySeverity[event.severity] += 1;
  }

  let consumed = 0;
  return SEVERITY_ORDER.map((severity) => {
    const count = bySeverity[severity];
    const share = events.length === 0 ? 0 : (count / events.length) * 100;
    const segment = {
      severity,
      count,
      percent: percent(count, events.length),
      dash: Number(share.toFixed(2)),
      offset: Number((-consumed).toFixed(2)),
    };
    consumed += share;
    return segment;
  });
}

// One honest, plain-English takeaway under the charts, derived from the
// same simulated events. Returns null when there is nothing to chart.
export function chartInsight(events) {
  if (events.length === 0) return null;
  const [busiest] = typeBreakdown(events);
  const urgent = events.filter(
    (event) => event.severity === "critical" || event.severity === "high",
  ).length;
  return {
    busiestType: busiest.type,
    busiestCount: busiest.count,
    busiestPercent: busiest.percent,
    urgentCount: urgent,
    urgentPercent: percent(urgent, events.length),
    total: events.length,
  };
}

// Highest severity present overall — used for the donut centre label.
export function topSeverity(events) {
  let top = null;
  for (const event of events) {
    if (top === null || (SEVERITY_RANK[event.severity] ?? 0) > SEVERITY_RANK[top]) {
      top = event.severity;
    }
  }
  return top;
}
