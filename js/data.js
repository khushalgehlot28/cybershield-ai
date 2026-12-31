// CyberShield AI — simulated sample data only.
// Nothing here is a real attack, real log, or real network traffic.
// Defensive-security learning project: every value below is invented for the demo.

export const DATA_NOTICE =
  "Simulated sample data for learning — not real attacks, logs, or network traffic.";

export const sampleEvents = [
  { id: "EVT-1001", time: "09:12", type: "Failed login burst", severity: "high", source: "203.0.113.14", status: "investigating" },
  { id: "EVT-1002", time: "09:26", type: "Port scan pattern", severity: "medium", source: "198.51.100.7", status: "monitoring" },
  { id: "EVT-1003", time: "09:41", type: "404 probing", severity: "low", source: "192.0.2.88", status: "closed" },
  { id: "EVT-1004", time: "10:03", type: "Suspicious user-agent", severity: "medium", source: "203.0.113.52", status: "monitoring" },
  { id: "EVT-1005", time: "10:18", type: "Failed login burst", severity: "critical", source: "198.51.100.23", status: "investigating" },
];

const SEVERITY_WEIGHT = { low: 1, medium: 3, high: 6, critical: 10 };

export function summariseEvents(events) {
  const bySeverity = { low: 0, medium: 0, high: 0, critical: 0 };
  let open = 0;
  for (const event of events) {
    if (event.severity in bySeverity) bySeverity[event.severity] += 1;
    if (event.status !== "closed") open += 1;
  }
  const riskScore = events.reduce(
    (total, event) => total + (SEVERITY_WEIGHT[event.severity] ?? 0),
    0,
  );
  return { total: events.length, open, bySeverity, riskScore };
}

// --- Day 2: SOC layout data (still simulated / structural only) ---

// Sidebar sections. `day` is the streak day the section becomes real;
// until then the nav shows an honest "Day N" badge instead of pretending.
export const NAV_ITEMS = [
  { id: "overview", label: "Overview", href: "#main", day: 1 },
  { id: "severity", label: "Severity mix", href: "#severity", day: 2 },
  { id: "events", label: "Threat feed", href: "#events-panel", day: 3 },
  { id: "charts", label: "Threat charts", href: "#charts", day: 4 },
  { id: "logs", label: "Log analyser", href: "#logs", day: 5 },
  { id: "detectors", label: "Detectors", href: "#detectors", day: 6 },
  { id: "ips", label: "Suspicious IPs", href: "#ips", day: 8 },
  { id: "password", label: "Password checker", href: "#password", day: 9 },
  { id: "phishing", label: "Phishing URL checker", href: "#phishing", day: 10 },
  { id: "headers", label: "Header scanner demo", href: "#headers", day: 11 },
  { id: "incidents", label: "Incidents", href: "#incidents", day: 12 },
  { id: "roadmap", label: "30-day roadmap", href: "#roadmap", day: 1 },
];

export const CURRENT_DAY = 12;

// Day 7: first public deployment (Vercel, SSO off). Simulated data only.
export const LIVE_URL = "https://cybershield-ai-khushalkggehlot-8720.vercel.app";

// Invented demo health values for the dark status panel — not real systems.
export const demoHealth = [
  { name: "Event ingestion (simulated)", state: "Streaming", tone: "green" },
  { name: "Log analyser (Day 5)", state: "Local-only parsing", tone: "green" },
  { name: "Detector engine (Day 6)", state: "3 rules live", tone: "green" },
  { name: "Live demo (Day 7)", state: "Deployed on Vercel", tone: "green" },
  { name: "Alert rules (planned Day 16)", state: "Not built yet", tone: "amber" },
  { name: "Suspicious IP table (Day 8)", state: "Risk scoring live", tone: "green" },
  { name: "Password checker (Day 9)", state: "Local-only, nothing stored", tone: "green" },
  { name: "Phishing URL checker (Day 10)", state: "Local-only, URL never opened", tone: "green" },
  { name: "Header scanner demo (Day 11)", state: "Sample/pasted headers only, no site scanned", tone: "green" },
  { name: "Incident workflow (Day 12)", state: "Simulated incidents, in-memory only", tone: "green" },
];

// Percentage share per severity, highest first, safe on empty input.
export function severityBreakdown(events) {
  const { bySeverity, total } = summariseEvents(events);
  return ["critical", "high", "medium", "low"].map((severity) => ({
    severity,
    count: bySeverity[severity],
    percent: total === 0 ? 0 : Math.round((bySeverity[severity] / total) * 100),
  }));
}

// KPI card models for the overview row, derived from the sample summary.
export function kpiCards(events) {
  const summary = summariseEvents(events);
  const urgent = summary.bySeverity.critical + summary.bySeverity.high;
  return [
    { value: summary.total, label: "Sample events today", hint: "All simulated" },
    { value: summary.open, label: "Open / being watched", hint: `${summary.total - summary.open} closed` },
    { value: urgent, label: "High + critical", hint: urgent > 0 ? "Needs analyst eyes first" : "Nothing urgent" },
    { value: summary.riskScore, label: "Demo risk score", hint: "Severity-weighted" },
  ];
}
