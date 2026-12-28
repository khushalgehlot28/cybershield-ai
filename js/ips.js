// CyberShield AI — Day 8: suspicious IP table + risk scoring.
//
// Pure aggregation over events that already exist (the simulated feed,
// the Day 6 detector sample, or Day 5 parsed log lines). Nothing here
// looks up, probes, or contacts a real address: the bundled samples use
// reserved documentation IP ranges only, and the score is a transparent
// teaching model — every point is explained in plain English so an
// analyst can disagree with it, which is the point of showing reasons.

const SUSPICIOUS_PATHS = ["/.env", "/wp-login", "/wp-admin", "/.git", "/phpmyadmin", "/backup"];
const SEVERITY_POINTS = { critical: 15, high: 10, medium: 4, low: 0 };

export const RISK_BANDS = [
  { level: "critical", min: 70 },
  { level: "high", min: 45 },
  { level: "medium", min: 20 },
  { level: "low", min: 0 },
];

export function riskLevel(score) {
  const band = RISK_BANDS.find((entry) => score >= entry.min);
  return band ? band.level : "low";
}

function sourceOf(event) {
  const source = event?.ip ?? event?.source ?? "—";
  return source && source !== "—" ? String(source) : null;
}

function isAuthFailure(event) {
  const label = `${event.category ?? ""} ${event.type ?? ""}`.toLowerCase();
  return event.status === 401 || label.includes("auth failure") || label.includes("failed login");
}

function isNotFound(event) {
  const label = `${event.category ?? ""} ${event.type ?? ""}`.toLowerCase();
  return event.status === 404 || label.includes("not found") || label.includes("404");
}

function isSuspicious(event) {
  const label = `${event.category ?? ""} ${event.type ?? ""}`.toLowerCase();
  const path = String(event.path ?? "").toLowerCase();
  return (
    label.includes("suspicious") ||
    label.includes("scanner") ||
    label.includes("impossible travel") ||
    SUSPICIOUS_PATHS.some((needle) => path.includes(needle))
  );
}

// Score one source's aggregated signals. Each component is capped so a
// single noisy signal cannot max the score on its own, and each returns
// a plain-English reason carrying its points.
function scoreSignals(signals) {
  const parts = [];
  const add = (points, reason) => {
    if (points > 0) parts.push({ points, reason });
  };

  add(
    Math.min(signals.authFailures * 8, 40),
    `${signals.authFailures} failed login${signals.authFailures === 1 ? "" : "s"} — repeated guessing is the classic brute-force shape`,
  );
  add(
    Math.min(Math.max(signals.distinctPorts - 1, 0) * 6, 36),
    `${signals.distinctPorts} distinct ports touched — normal use sticks to one or two services`,
  );
  add(
    Math.min(signals.distinctNotFoundPaths * 6, 30),
    `${signals.distinctNotFoundPaths} distinct missing path${signals.distinctNotFoundPaths === 1 ? "" : "s"} requested — looks like probing for hidden files`,
  );
  add(
    Math.min(signals.suspicious * 12, 24),
    `${signals.suspicious} suspicious signal${signals.suspicious === 1 ? "" : "s"} (probe path, scanner user-agent, or odd sign-in)`,
  );
  add(
    Math.min(signals.severityPoints, 30),
    `severity mix adds up (${signals.highOrCritical} high/critical event${signals.highOrCritical === 1 ? "" : "s"})`,
  );
  add(signals.total >= 8 ? 10 : signals.total >= 5 ? 5 : 0, `${signals.total} events from this one source`);
  add(
    Math.min(signals.investigating * 4, 8),
    `${signals.investigating} event${signals.investigating === 1 ? "" : "s"} still under investigation`,
  );

  const score = Math.min(
    parts.reduce((total, part) => total + part.points, 0),
    100,
  );
  return { score, reasons: parts };
}

// Aggregate events per source IP and rank riskiest first. Accepts the
// feed shape ({source, type, severity, status}), detector/log shape
// ({ip, category, status, path, port, severity?}), or a mix.
export function aggregateIps(events) {
  const groups = new Map();
  for (const event of events ?? []) {
    const source = sourceOf(event);
    if (!source) continue;
    if (!groups.has(source)) groups.set(source, []);
    groups.get(source).push(event);
  }

  const rows = [...groups.entries()].map(([ip, group]) => {
    const notFoundPaths = new Set(
      group.filter(isNotFound).map((event) => event.path).filter((path) => path && path !== "—"),
    );
    const signals = {
      total: group.length,
      authFailures: group.filter(isAuthFailure).length,
      distinctPorts: new Set(group.map((event) => event.port).filter(Number.isInteger)).size,
      // Feed events carry no path; fall back to the 404 count there.
      distinctNotFoundPaths: notFoundPaths.size || group.filter(isNotFound).length,
      suspicious: group.filter(isSuspicious).length,
      severityPoints: group.reduce(
        (total, event) => total + (SEVERITY_POINTS[event.severity] ?? 0),
        0,
      ),
      highOrCritical: group.filter(
        (event) => event.severity === "high" || event.severity === "critical",
      ).length,
      investigating: group.filter((event) => event.status === "investigating").length,
    };
    const { score, reasons } = scoreSignals(signals);
    return {
      ip,
      score,
      level: riskLevel(score),
      reasons,
      ...signals,
      types: [...new Set(group.map((event) => event.type ?? event.category).filter(Boolean))],
    };
  });

  return rows.sort(
    (a, b) => b.score - a.score || b.total - a.total || a.ip.localeCompare(b.ip),
  );
}

export function summariseIps(rows) {
  const list = rows ?? [];
  return {
    sources: list.length,
    highOrAbove: list.filter((row) => row.score >= 45).length,
    top: list[0] ?? null,
  };
}
