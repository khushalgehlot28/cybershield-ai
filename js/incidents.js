// CyberShield AI — Day 12: incident list + severity workflow.
// Pure logic over invented, simulated incidents only (documentation IPs,
// no real systems, people, or tickets). An incident is what a SOC analyst
// opens when detector alerts / sample events need a human decision: it has
// a severity, a workflow status, evidence, and one clear next step.
// Nothing here contacts, blocks, or changes any real system; moving an
// incident through the workflow only changes this demo's in-memory list.

export const INCIDENT_STATUSES = [
  { id: "new", label: "New", hint: "Not yet looked at — triage first" },
  { id: "investigating", label: "Investigating", hint: "Analyst is checking evidence" },
  { id: "contained", label: "Contained", hint: "Spread stopped, clean-up pending" },
  { id: "resolved", label: "Resolved", hint: "Fixed, waiting for a final check" },
  { id: "closed", label: "Closed", hint: "Done and documented" },
];

export const SEVERITIES = ["critical", "high", "medium", "low"];

const STATUS_ORDER = Object.fromEntries(
  INCIDENT_STATUSES.map((status, index) => [status.id, index]),
);
const SEVERITY_RANK = { low: 1, medium: 2, high: 3, critical: 4 };

// Honest SOC stages: work moves forward one stage at a time, and a
// contained/resolved incident can be sent back to investigating if new
// evidence appears. Skipping straight from new to closed is not allowed —
// that is exactly the shortcut a real workflow exists to prevent.
const ALLOWED_TRANSITIONS = {
  new: ["investigating"],
  investigating: ["contained", "resolved"],
  contained: ["investigating", "resolved"],
  resolved: ["investigating", "closed"],
  closed: ["investigating"],
};

// First-response target in minutes per severity (demo values, labelled as
// such in the UI). Critical work should never sit untouched for hours.
export const RESPONSE_TARGET_MINUTES = {
  critical: 60,
  high: 240,
  medium: 1440,
  low: 4320,
};

// Invented sample incidents covering every status and severity, so the
// filters and counts have something honest to show. Documentation IPs only.
export const SAMPLE_INCIDENTS = [
  {
    id: "INC-2001",
    title: "Brute-force login burst against the demo login page",
    severity: "critical",
    status: "investigating",
    source: "203.0.113.14",
    opened: "09:12",
    ageMinutes: 95,
    evidence: "6 auth failures from one source in the simulated detector sample (threshold 5).",
    nextStep: "Check whether any login later succeeded, then enforce rate limiting and MFA.",
  },
  {
    id: "INC-2002",
    title: "Port-scan pattern from a single source",
    severity: "medium",
    status: "new",
    source: "198.51.100.7",
    opened: "09:14",
    ageMinutes: 92,
    evidence: "8 distinct ports touched by one source in the simulated sample (threshold 6).",
    nextStep: "Confirm only intended ports are exposed and review firewall rules.",
  },
  {
    id: "INC-2003",
    title: "404 probing for admin and config paths",
    severity: "high",
    status: "contained",
    source: "192.0.2.88",
    opened: "09:15",
    ageMinutes: 88,
    evidence: "6 distinct missing paths probed, including /.env and /.git/config (simulated).",
    nextStep: "Verify no sensitive file is web-reachable, then watch for repeat probing.",
  },
  {
    id: "INC-2004",
    title: "Suspicious scanner-like user-agent in sample logs",
    severity: "medium",
    status: "investigating",
    source: "203.0.113.52",
    opened: "10:03",
    ageMinutes: 44,
    evidence: "Scanner-style user-agent string in the simulated log sample.",
    nextStep: "Compare with normal traffic for that path before deciding it is hostile.",
  },
  {
    id: "INC-2005",
    title: "Repeated failed logins, second source",
    severity: "high",
    status: "new",
    source: "198.51.100.23",
    opened: "10:18",
    ageMinutes: 31,
    evidence: "Failed-login burst in the simulated sample events; no success seen yet.",
    nextStep: "Triage now: confirm the account owner and check for a later success.",
  },
  {
    id: "INC-2006",
    title: "Single 404 for a missing favicon",
    severity: "low",
    status: "resolved",
    source: "203.0.113.52",
    opened: "09:19",
    ageMinutes: 210,
    evidence: "One not-found request for /favicon.ico in the simulated sample — benign.",
    nextStep: "Final check, then close with a note that it was normal browser behaviour.",
  },
  {
    id: "INC-2007",
    title: "Old probing incident, documented and closed",
    severity: "low",
    status: "closed",
    source: "192.0.2.88",
    opened: "08:40",
    ageMinutes: 600,
    evidence: "Earlier simulated 404 probing; paths reviewed, nothing exposed.",
    nextStep: "None — closed. Reopen only if the same source probes again.",
  },
  {
    id: "INC-2008",
    title: "Critical-severity sample event awaiting containment decision",
    severity: "critical",
    status: "new",
    source: "198.51.100.23",
    opened: "10:41",
    ageMinutes: 12,
    evidence: "Highest-severity event in the simulated sample feed, still unassigned.",
    nextStep: "Assign an analyst immediately and decide whether containment is needed.",
  },
];

// Turn Day 6 detector alerts into fresh incidents, so the workflow starts
// where detection ends. Every alert becomes one "new" incident.
export function incidentsFromAlerts(alerts, startNumber = 2100) {
  return (alerts ?? []).map((alert, index) => ({
    id: `INC-${startNumber + index + 1}`,
    title: alert.type,
    severity: SEVERITIES.includes(alert.severity) ? alert.severity : "medium",
    status: "new",
    source: alert.source,
    opened: "—",
    ageMinutes: 0,
    evidence: alert.evidence,
    nextStep: alert.recommendation,
  }));
}

export function nextStatuses(status) {
  return [...(ALLOWED_TRANSITIONS[status] ?? [])];
}

export function canTransition(incident, nextStatus) {
  return nextStatuses(incident?.status).includes(nextStatus);
}

// Returns a new incident (never mutates the original) or null when the
// move is not an allowed workflow step.
export function transitionIncident(incident, nextStatus) {
  if (!incident || !canTransition(incident, nextStatus)) return null;
  return { ...incident, status: nextStatus };
}

// The single most useful next action, derived from status + severity so
// the list always answers "what do I do with this one?".
export function analystNextStep(incident) {
  if (!incident) return "";
  if (incident.status === "closed") return "None — closed. Reopen only on new evidence.";
  if (incident.status === "new" && (incident.severity === "critical" || incident.severity === "high")) {
    return `Triage first: ${incident.nextStep}`;
  }
  return incident.nextStep;
}

export function isOverdue(incident) {
  if (!incident || incident.status === "resolved" || incident.status === "closed") return false;
  const target = RESPONSE_TARGET_MINUTES[incident.severity];
  return Number.isFinite(target) && incident.ageMinutes > target;
}

export function filterIncidents(incidents, { severity = "all", status = "all", query = "" } = {}) {
  const needle = String(query).trim().toLowerCase();
  return (incidents ?? []).filter((incident) => {
    if (severity !== "all" && incident.severity !== severity) return false;
    if (status !== "all" && incident.status !== status) return false;
    if (needle) {
      const haystack = `${incident.id} ${incident.title} ${incident.source}`.toLowerCase();
      if (!haystack.includes(needle)) return false;
    }
    return true;
  });
}

// Default order is the order an analyst should work: open before closed,
// most severe first, oldest (largest age) first inside a severity.
export function sortIncidents(incidents, sortBy = "priority") {
  const rows = [...(incidents ?? [])];
  const openRank = (incident) =>
    incident.status === "closed" ? 2 : incident.status === "resolved" ? 1 : 0;
  if (sortBy === "newest") {
    return rows.sort((a, b) => a.ageMinutes - b.ageMinutes || a.id.localeCompare(b.id));
  }
  if (sortBy === "oldest") {
    return rows.sort((a, b) => b.ageMinutes - a.ageMinutes || a.id.localeCompare(b.id));
  }
  if (sortBy === "status") {
    return rows.sort(
      (a, b) =>
        STATUS_ORDER[a.status] - STATUS_ORDER[b.status] ||
        SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
        a.id.localeCompare(b.id),
    );
  }
  return rows.sort(
    (a, b) =>
      openRank(a) - openRank(b) ||
      SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
      b.ageMinutes - a.ageMinutes ||
      a.id.localeCompare(b.id),
  );
}

export function summariseIncidents(incidents) {
  const byStatus = Object.fromEntries(INCIDENT_STATUSES.map((status) => [status.id, 0]));
  const bySeverity = { low: 0, medium: 0, high: 0, critical: 0 };
  let overdue = 0;
  for (const incident of incidents ?? []) {
    if (incident.status in byStatus) byStatus[incident.status] += 1;
    if (incident.severity in bySeverity) bySeverity[incident.severity] += 1;
    if (isOverdue(incident)) overdue += 1;
  }
  const total = incidents?.length ?? 0;
  const open = total - byStatus.resolved - byStatus.closed;
  return { total, open, overdue, byStatus, bySeverity };
}
