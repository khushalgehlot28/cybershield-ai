// CyberShield AI — Day 6: defensive detectors (brute force, port scan,
// 404 probing). Pure counting logic over events that already exist —
// either the Day 5 log analyser's parsed events or the simulated sample
// below. Nothing here probes, scans, or contacts any real system; the
// sample uses reserved documentation IP ranges only.

export const DETECTOR_RULES = [
  {
    id: "brute-force",
    label: "Brute-force login attempts",
    threshold: 5,
    unit: "auth failures from one source",
    description:
      "Repeated failed logins from the same source can mean password guessing. Counted per source IP.",
    recommendation:
      "Check the account for a later successful login, enforce rate limiting / lockout, and require MFA.",
  },
  {
    id: "port-scan",
    label: "Port-scan pattern",
    threshold: 6,
    unit: "distinct ports touched by one source",
    description:
      "One source touching many different ports in a short sample looks like service discovery, not normal use.",
    recommendation:
      "Confirm only intended ports are exposed, review firewall rules, and watch the source for follow-up probes.",
  },
  {
    id: "not-found-probing",
    label: "404 probing",
    threshold: 5,
    unit: "distinct missing paths from one source",
    description:
      "Many different not-found paths from one source suggests directory / file enumeration.",
    recommendation:
      "Review which paths were probed, keep admin and config files off the public web root, and alert on repeats.",
  },
];

const ruleById = Object.fromEntries(DETECTOR_RULES.map((rule) => [rule.id, rule]));

// Simulated detector sample: invented events, documentation IPs only.
// Built so each rule fires exactly once, plus benign traffic that must
// stay quiet — that contrast is the teaching point.
export const SAMPLE_DETECTOR_EVENTS = [
  // Brute force: 6 auth failures from one source (threshold 5).
  ...[1, 2, 3, 4, 5, 6].map((n) => ({
    ip: "203.0.113.14",
    category: "Auth failure",
    status: 401,
    path: "/login",
    port: 443,
    time: `09:12:0${n}`,
  })),
  // Port scan: 8 distinct ports from one source (threshold 6).
  ...[21, 22, 23, 25, 53, 80, 443, 3389].map((port, index) => ({
    ip: "198.51.100.7",
    category: "Connection attempt",
    status: null,
    path: "—",
    port,
    time: `09:14:${String(index * 3).padStart(2, "0")}`,
  })),
  // 404 probing: 6 distinct missing paths from one source (threshold 5).
  ...["/.env", "/wp-admin", "/.git/config", "/backup.zip", "/phpmyadmin", "/old-admin"].map(
    (path, index) => ({
      ip: "192.0.2.88",
      category: "Not found (404)",
      status: 404,
      path,
      port: 443,
      time: `09:15:${String(index * 4).padStart(2, "0")}`,
    }),
  ),
  // Benign traffic: normal use that no rule should flag.
  { ip: "192.0.2.10", category: "Successful request", status: 200, path: "/dashboard", port: 443, time: "09:16:20" },
  { ip: "192.0.2.10", category: "Successful request", status: 200, path: "/reports", port: 443, time: "09:17:02" },
  { ip: "198.51.100.23", category: "Auth failure", status: 401, path: "/login", port: 443, time: "09:18:31" },
  { ip: "203.0.113.52", category: "Not found (404)", status: 404, path: "/favicon.ico", port: 443, time: "09:19:10" },
];

function sourceOf(event) {
  const source = event?.ip ?? event?.source ?? "—";
  return source && source !== "—" ? String(source) : null;
}

function groupBySource(events) {
  const groups = new Map();
  for (const event of events ?? []) {
    const source = sourceOf(event);
    if (!source) continue;
    if (!groups.has(source)) groups.set(source, []);
    groups.get(source).push(event);
  }
  return groups;
}

// Severity grows with how far past the threshold the evidence goes, so a
// borderline hit reads differently from an obvious burst.
function severityFor(count, threshold, base) {
  if (count >= threshold * 2) return "critical";
  if (count >= Math.ceil(threshold * 1.5)) return base === "medium" ? "high" : "critical";
  return base;
}

function makeAlert(rule, source, evidenceEvents, distinctValues, baseSeverity) {
  const count = evidenceEvents.length;
  return {
    id: `${rule.id}:${source}`,
    ruleId: rule.id,
    type: rule.label,
    source,
    count,
    distinct: distinctValues.length,
    distinctValues,
    threshold: rule.threshold,
    severity: severityFor(Math.max(count, distinctValues.length), rule.threshold, baseSeverity),
    evidence: `${count} event${count === 1 ? "" : "s"} · ${distinctValues.length} distinct · threshold ${rule.threshold} (${rule.unit})`,
    recommendation: rule.recommendation,
  };
}

export function detectBruteForce(events, threshold = ruleById["brute-force"].threshold) {
  const rule = { ...ruleById["brute-force"], threshold };
  const alerts = [];
  for (const [source, group] of groupBySource(events)) {
    const failures = group.filter(
      (event) => event.category === "Auth failure" || event.status === 401,
    );
    if (failures.length >= threshold) {
      const paths = [...new Set(failures.map((event) => event.path).filter((p) => p && p !== "—"))];
      alerts.push(makeAlert(rule, source, failures, paths.length ? paths : ["/login"], "high"));
    }
  }
  return alerts;
}

export function detectPortScan(events, threshold = ruleById["port-scan"].threshold) {
  const rule = { ...ruleById["port-scan"], threshold };
  const alerts = [];
  for (const [source, group] of groupBySource(events)) {
    const withPorts = group.filter((event) => Number.isInteger(event.port));
    const ports = [...new Set(withPorts.map((event) => event.port))].sort((a, b) => a - b);
    if (ports.length >= threshold) {
      alerts.push(makeAlert(rule, source, withPorts, ports, "medium"));
    }
  }
  return alerts;
}

export function detectNotFoundProbing(events, threshold = ruleById["not-found-probing"].threshold) {
  const rule = { ...ruleById["not-found-probing"], threshold };
  const alerts = [];
  for (const [source, group] of groupBySource(events)) {
    const missing = group.filter((event) => event.status === 404);
    const paths = [...new Set(missing.map((event) => event.path).filter((p) => p && p !== "—"))];
    if (paths.length >= threshold) {
      alerts.push(makeAlert(rule, source, missing, paths, "medium"));
    }
  }
  return alerts;
}

const SEVERITY_RANK = { low: 1, medium: 2, high: 3, critical: 4 };

// Run all three rules; alerts come back most severe first, then by count,
// so the analyst reads the worst thing at the top.
export function runDetectors(events) {
  return [
    ...detectBruteForce(events),
    ...detectPortScan(events),
    ...detectNotFoundProbing(events),
  ].sort(
    (a, b) =>
      SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
      b.count - a.count ||
      a.type.localeCompare(b.type) ||
      a.source.localeCompare(b.source),
  );
}

export function summariseDetectors(alerts) {
  const bySeverity = { low: 0, medium: 0, high: 0, critical: 0 };
  const sources = new Set();
  for (const alert of alerts ?? []) {
    if (alert.severity in bySeverity) bySeverity[alert.severity] += 1;
    sources.add(alert.source);
  }
  return {
    total: alerts?.length ?? 0,
    sources: sources.size,
    bySeverity,
    rulesFired: [...new Set((alerts ?? []).map((alert) => alert.ruleId))],
  };
}
