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
