// CyberShield AI — Day 5: log analyser (defensive, local-only).
// Pasted text is parsed in the browser; nothing is uploaded anywhere.
// The bundled sample uses reserved documentation IP ranges only.

export const MAX_LOG_LINES = 500;

export const SAMPLE_LOG = [
  '203.0.113.14 - - [24/Dec/2026:09:12:01 +0530] "POST /login HTTP/1.1" 401 512 "-" "Mozilla/5.0"',
  '203.0.113.14 - - [24/Dec/2026:09:12:09 +0530] "POST /login HTTP/1.1" 401 512 "-" "Mozilla/5.0"',
  '198.51.100.7 - - [24/Dec/2026:09:14:44 +0530] "GET /.env HTTP/1.1" 404 153 "-" "sqlmap/1.8"',
  '192.0.2.88 - - [24/Dec/2026:09:15:02 +0530] "GET /old-admin HTTP/1.1" 404 153 "-" "Mozilla/5.0"',
  '192.0.2.10 - - [24/Dec/2026:09:16:20 +0530] "GET /dashboard HTTP/1.1" 200 4210 "-" "Mozilla/5.0"',
  '198.51.100.23 - - [24/Dec/2026:09:18:31 +0530] "GET /wp-login.php HTTP/1.1" 403 221 "-" "Nikto/2.5"',
  '2026-12-24T09:20:05Z WARN auth failed login ip=203.0.113.52 user=demo',
  '2026-12-24T09:21:40Z INFO auth login success ip=192.0.2.10 user=demo',
  '203.0.113.99 - - [24/Dec/2026:09:23:12 +0530] "GET /api/report HTTP/1.1" 500 87 "-" "Mozilla/5.0"',
  'this line is not a recognisable log entry',
].join("\n");

const APACHE_RE =
  /^(\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)(?:\s+HTTP\/[\d.]+)?"\s+(\d{3})\s+(\S+)(?:\s+"[^"]*"\s+"([^"]*)")?/;
const SIMPLE_RE =
  /^(\d{4}-\d{2}-\d{2}T[\d:]+Z?)\s+(INFO|WARN|ERROR|DEBUG)\s+(.*)$/i;
const IP_RE = /\b(\d{1,3}(?:\.\d{1,3}){3})\b/;

const SUSPICIOUS_PATHS = ["/.env", "/wp-login", "/wp-admin", "/.git", "/phpmyadmin", "../", "%2e%2e"];
const SCANNER_UAS = ["sqlmap", "nikto", "nmap", "masscan", "hydra"];

export function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function classify({ status, path = "", userAgent = "", message = "" }) {
  const lowerPath = path.toLowerCase();
  const lowerUa = userAgent.toLowerCase();
  const lowerMsg = message.toLowerCase();

  if (SUSPICIOUS_PATHS.some((needle) => lowerPath.includes(needle))) {
    return { category: "Suspicious path probe", severity: "high", reason: `Path "${path}" is a common probe target` };
  }
  if (SCANNER_UAS.some((needle) => lowerUa.includes(needle))) {
    return { category: "Scanner user-agent", severity: "high", reason: `User-agent "${userAgent}" looks like a scanning tool` };
  }
  if (status === 401 || status === 403 || lowerMsg.includes("failed login")) {
    return { category: "Auth failure", severity: "medium", reason: status ? `HTTP ${status} — access refused` : "Failed login recorded" };
  }
  if (status === 404) {
    return { category: "Not found (404)", severity: "low", reason: "Requested path does not exist — watch for repeats" };
  }
  if (status >= 500) {
    return { category: "Server error", severity: "medium", reason: `HTTP ${status} — server-side failure` };
  }
  if (status >= 200 && status < 300) {
    return { category: "Successful request", severity: "low", reason: `HTTP ${status} — normal response` };
  }
  if (status >= 300 && status < 400) {
    return { category: "Redirect", severity: "low", reason: `HTTP ${status} — redirected` };
  }
  if (lowerMsg.includes("login success")) {
    return { category: "Successful login", severity: "low", reason: "Login succeeded" };
  }
  return { category: "Other event", severity: "low", reason: "Parsed, but no defensive rule matched" };
}

export function parseLogLine(raw, lineNumber = 1) {
  const line = String(raw).trim();
  if (!line) return null;

  const apache = line.match(APACHE_RE);
  if (apache) {
    const [, ip, time, method, path, statusText, , userAgent = ""] = apache;
    const status = Number(statusText);
    return {
      line: lineNumber, raw: line, ip, time, method, path, status, userAgent,
      event: `${method} ${path}`,
      ...classify({ status, path, userAgent }),
    };
  }

  const simple = line.match(SIMPLE_RE);
  if (simple) {
    const [, time, level, message] = simple;
    const ip = message.match(IP_RE)?.[1] ?? "—";
    return {
      line: lineNumber, raw: line, ip, time, method: "—", path: "—",
      status: null, userAgent: "", event: message,
      ...classify({ status: null, message }),
      ...(level.toUpperCase() === "ERROR" ? { severity: "medium" } : {}),
    };
  }

  return {
    line: lineNumber, raw: line, ip: "—", time: "—", method: "—", path: "—",
    status: null, userAgent: "", event: line,
    category: "Unparsed", severity: "low",
    reason: "Format not recognised (try Apache combined or ISO-time lines)",
  };
}

export function parseLogs(text) {
  const allLines = String(text ?? "").split(/\r?\n/);
  const truncated = allLines.length > MAX_LOG_LINES;
  const events = allLines
    .slice(0, MAX_LOG_LINES)
    .map((raw, index) => parseLogLine(raw, index + 1))
    .filter(Boolean);
  return {
    events,
    totalLines: allLines.filter((line) => line.trim()).length,
    unparsed: events.filter((event) => event.category === "Unparsed").length,
    truncated,
    maxLines: MAX_LOG_LINES,
  };
}

export function summariseLogs(events) {
  const byCategory = {};
  const byIp = {};
  let flagged = 0;
  for (const event of events) {
    byCategory[event.category] = (byCategory[event.category] ?? 0) + 1;
    if (event.ip !== "—") byIp[event.ip] = (byIp[event.ip] ?? 0) + 1;
    if (event.severity === "high" || event.severity === "critical") flagged += 1;
  }
  const topIps = Object.entries(byIp)
    .map(([ip, count]) => ({ ip, count }))
    .sort((a, b) => b.count - a.count || a.ip.localeCompare(b.ip))
    .slice(0, 5);
  return {
    total: events.length,
    flagged,
    authFailures: byCategory["Auth failure"] ?? 0,
    notFound: byCategory["Not found (404)"] ?? 0,
    byCategory,
    topIps,
  };
}
