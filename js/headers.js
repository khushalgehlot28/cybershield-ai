// CyberShield AI — Day 11: security-header scanner demo (pure logic).
// Honest limits, stated plainly in the UI: this NEVER scans, fetches,
// probes, or contacts any real site. A browser also cannot read another
// site's response headers, so this is a teaching demo over header text
// you paste, or over the invented sample targets below. Nothing pasted
// here is sent or stored. Defensive configuration advice only.

export const SAMPLE_TARGETS = {
  good: {
    label: "Well-configured invented sample (shop.example)",
    scheme: "https",
    headers: [
      "HTTP/2 200",
      "content-type: text/html; charset=utf-8",
      "strict-transport-security: max-age=63072000; includeSubDomains; preload",
      "content-security-policy: default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
      "x-content-type-options: nosniff",
      "x-frame-options: DENY",
      "referrer-policy: strict-origin-when-cross-origin",
      "permissions-policy: camera=(), microphone=(), geolocation=()",
      "set-cookie: session=invented-demo-value; Path=/; Secure; HttpOnly; SameSite=Lax",
      "cache-control: no-store",
    ].join("\n"),
  },
  poor: {
    label: "Poorly-configured invented sample (old-portal.example)",
    scheme: "http",
    headers: [
      "HTTP/1.1 200 OK",
      "server: Apache/2.4.49 (Unix)",
      "x-powered-by: PHP/7.4.3",
      "content-type: text/html",
      "set-cookie: session=invented-demo-value; Path=/",
    ].join("\n"),
  },
};

export function gradeBand(score) {
  if (score >= 85) return "well configured";
  if (score >= 60) return "mostly covered";
  if (score >= 35) return "gaps to fix";
  return "poorly configured";
}

// Parse pasted "name: value" lines. The status line (HTTP/...) and
// blank lines are recognised; anything else is counted as ignored,
// never silently treated as a header. Duplicate names (Set-Cookie!)
// are kept as separate values.
export function parseHeaders(text) {
  const headers = {};
  let statusLine = "";
  let ignored = 0;
  for (const rawLine of String(text ?? "").split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    if (/^https?\//i.test(line)) {
      statusLine = line;
      continue;
    }
    const match = line.match(/^([!#$%&'*+\-.^_`|~0-9A-Za-z]+)\s*:\s*(.*)$/);
    if (!match) {
      ignored += 1;
      continue;
    }
    const name = match[1].toLowerCase();
    (headers[name] ??= []).push(match[2].trim());
  }
  return { headers, statusLine, ignored };
}

const first = (headers, name) => headers[name]?.[0] ?? "";

// Check pasted/sample header text. `scheme` is "https", "http", or
// "unknown" (pasted headers alone do not prove how they were served).
// Every check carries its points, a plain-English detail, and a fix
// snippet a developer can copy into their server config.
export function checkHeaders(text, { scheme = "unknown" } = {}) {
  const { headers, statusLine, ignored } = parseHeaders(text);
  const count = Object.values(headers).reduce((n, v) => n + v.length, 0);
  const findings = [];
  const add = (id, label, max, points, detail, fix) => {
    findings.push({
      id, label, max, points, detail, fix,
      status: points === max ? "pass" : points > 0 ? "warn" : "fail",
    });
  };

  if (count === 0) {
    return {
      empty: true, count, ignored, statusLine, score: 0,
      band: "empty", findings,
      tips: ["Paste response headers (one “name: value” per line) or load an invented sample — nothing is fetched from any site."],
    };
  }

  // HTTPS + HSTS (15): HSTS only counts when served over HTTPS.
  const hsts = first(headers, "strict-transport-security");
  const maxAge = Number(hsts.match(/max-age\s*=\s*"?(\d+)/i)?.[1] ?? 0);
  if (scheme === "http") {
    add("hsts", "HTTPS + HSTS", 15, 0,
      "This sample is served over plain http, so traffic is unencrypted and HSTS cannot protect it. HTTPS comes first; HSTS then stops browsers falling back to http.",
      "Serve the site over HTTPS, then add: Strict-Transport-Security: max-age=31536000; includeSubDomains");
  } else if (!hsts) {
    add("hsts", "HTTPS + HSTS", 15, 0,
      "No Strict-Transport-Security header: a first visit (or a typed http:// link) can still be downgraded to plain http and intercepted.",
      "Strict-Transport-Security: max-age=31536000; includeSubDomains");
  } else if (maxAge < 15552000) {
    add("hsts", "HTTPS + HSTS", 15, 8,
      `HSTS is present but max-age is only ${maxAge} seconds — browsers forget the rule quickly. Six months (15552000) or a year is the usual floor.`,
      "Strict-Transport-Security: max-age=31536000; includeSubDomains");
  } else {
    add("hsts", "HTTPS + HSTS", 15, 15,
      `HSTS pins browsers to HTTPS for ${maxAge} seconds${/includesubdomains/i.test(hsts) ? ", subdomains included" : ""} — downgrade attacks have no opening.`,
      "");
  }

  // Content-Security-Policy (20), with quality downgrades.
  const csp = first(headers, "content-security-policy");
  if (!csp) {
    add("csp", "Content-Security-Policy", 20, 0,
      "No CSP: if any script injection slips in, the browser will happily run it and load from anywhere. CSP is the safety net that limits the blast radius.",
      "Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'");
  } else {
    const problems = [];
    if (/'unsafe-inline'/i.test(csp)) problems.push("'unsafe-inline' lets injected inline scripts run");
    if (/'unsafe-eval'/i.test(csp)) problems.push("'unsafe-eval' allows eval()-style code execution");
    if (/(^|[\s;])\*/.test(csp)) problems.push("a bare * wildcard trusts every origin");
    if (!/default-src|script-src/i.test(csp)) problems.push("no default-src/script-src, so scripts are unrestricted");
    if (problems.length) {
      add("csp", "Content-Security-Policy", 20, Math.max(5, 20 - problems.length * 6),
        `CSP is present but weakened: ${problems.join("; ")}.`,
        "Tighten towards: Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'");
    } else {
      add("csp", "Content-Security-Policy", 20, 20,
        "A restrictive CSP is set with no unsafe-inline/unsafe-eval/wildcard shortcuts spotted.",
        "");
    }
  }

  // X-Content-Type-Options (10).
  const xcto = first(headers, "x-content-type-options");
  if (/nosniff/i.test(xcto)) {
    add("xcto", "X-Content-Type-Options", 10, 10,
      "nosniff stops browsers guessing a file's type — an uploaded image cannot be reinterpreted as a script.",
      "");
  } else {
    add("xcto", "X-Content-Type-Options", 10, 0,
      "Missing nosniff: browsers may MIME-sniff responses, which can turn an innocent-looking upload into executable content.",
      "X-Content-Type-Options: nosniff");
  }

  // Clickjacking: X-Frame-Options or CSP frame-ancestors (15).
  const xfo = first(headers, "x-frame-options");
  const frameAncestors = csp.match(/frame-ancestors\s+([^;]+)/i)?.[1]?.trim() ?? "";
  if (/^(deny|sameorigin)$/i.test(xfo.trim()) || (frameAncestors && frameAncestors !== "*")) {
    add("framing", "Clickjacking protection", 15, 15,
      frameAncestors
        ? `CSP frame-ancestors (${frameAncestors}) controls who may embed this page in a frame.`
        : `X-Frame-Options: ${xfo.trim().toUpperCase()} stops other sites framing this page for clickjacking.`,
      "");
  } else if (xfo) {
    add("framing", "Clickjacking protection", 15, 5,
      `X-Frame-Options is set to “${xfo}”, which browsers do not enforce as DENY/SAMEORIGIN — use one of those, or CSP frame-ancestors.`,
      "X-Frame-Options: SAMEORIGIN");
  } else {
    add("framing", "Clickjacking protection", 15, 0,
      "Nothing stops another site embedding this page in an invisible frame and tricking clicks (clickjacking).",
      "X-Frame-Options: SAMEORIGIN  (or CSP: frame-ancestors 'self')");
  }

  // Referrer-Policy (10).
  const referrer = first(headers, "referrer-policy").toLowerCase();
  if (!referrer) {
    add("referrer", "Referrer-Policy", 10, 0,
      "No Referrer-Policy: full page URLs (which can contain tokens or IDs) may leak to every external link and resource.",
      "Referrer-Policy: strict-origin-when-cross-origin");
  } else if (/unsafe-url|no-referrer-when-downgrade/.test(referrer)) {
    add("referrer", "Referrer-Policy", 10, 4,
      `Referrer-Policy “${referrer}” still shares full URLs in cases a stricter policy would trim to just the origin.`,
      "Referrer-Policy: strict-origin-when-cross-origin");
  } else {
    add("referrer", "Referrer-Policy", 10, 10,
      `Referrer-Policy “${referrer}” keeps URL details from leaking to other sites.`,
      "");
  }

  // Permissions-Policy (10).
  if (first(headers, "permissions-policy") || first(headers, "feature-policy")) {
    add("permissions", "Permissions-Policy", 10, 10,
      "Browser features (camera, microphone, location…) are explicitly governed instead of left at defaults.",
      "");
  } else {
    add("permissions", "Permissions-Policy", 10, 0,
      "No Permissions-Policy: powerful features like camera/microphone/geolocation are not explicitly switched off for pages that never need them.",
      "Permissions-Policy: camera=(), microphone=(), geolocation=()");
  }

  // Cookie flags (10): every Set-Cookie is checked.
  const cookies = headers["set-cookie"] ?? [];
  if (!cookies.length) {
    add("cookies", "Cookie flags", 10, 10,
      "No Set-Cookie header in this text, so there is no cookie here to flag. (If the real site sets cookies on login pages, check those responses too.)",
      "");
  } else {
    const issues = [];
    cookies.forEach((cookie, i) => {
      const name = cookie.split("=")[0].trim() || `cookie ${i + 1}`;
      if (!/;\s*secure\b/i.test(cookie)) issues.push(`${name} lacks Secure (sent over http too)`);
      if (!/;\s*httponly\b/i.test(cookie)) issues.push(`${name} lacks HttpOnly (readable by scripts)`);
      if (!/;\s*samesite\s*=/i.test(cookie)) issues.push(`${name} lacks SameSite (CSRF protection left to defaults)`);
      if (/samesite\s*=\s*none/i.test(cookie) && !/;\s*secure\b/i.test(cookie)) {
        issues.push(`${name} uses SameSite=None without Secure, which browsers reject`);
      }
    });
    if (issues.length) {
      add("cookies", "Cookie flags", 10, Math.max(0, 10 - issues.length * 4),
        `Cookie flag gaps: ${issues.join("; ")}.`,
        "Set-Cookie: session=…; Path=/; Secure; HttpOnly; SameSite=Lax");
    } else {
      add("cookies", "Cookie flags", 10, 10,
        `All ${cookies.length} cookie(s) carry Secure, HttpOnly, and SameSite.`,
        "");
    }
  }

  // Information-leaking headers (10).
  const leaks = [];
  for (const name of ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"]) {
    const value = first(headers, name);
    if (!value) continue;
    leaks.push(/\d/.test(value)
      ? `${name}: ${value} (exact version helps attackers pick known exploits)`
      : `${name}: ${value} (names the stack for free)`);
  }
  if (leaks.length) {
    add("leaks", "Information leakage", 10, Math.max(0, 10 - leaks.length * 5),
      `Version/stack banners are exposed: ${leaks.join("; ")}.`,
      "Remove or genericise Server / X-Powered-By in your server config (e.g. server_tokens off; expose_php = Off).");
  } else {
    add("leaks", "Information leakage", 10, 10,
      "No Server/X-Powered-By style banners advertising the stack or its version.",
      "");
  }

  const score = findings.reduce((total, f) => total + f.points, 0);
  const failed = findings.filter((f) => f.status === "fail").length;
  const tips = [
    "Headers are seatbelts, not the whole car: they limit damage, but they do not fix injection, auth, or logic bugs.",
    "Roll CSP/HSTS out carefully — start with Content-Security-Policy-Report-Only and a short HSTS max-age, watch for breakage, then tighten.",
  ];
  if (scheme === "unknown") {
    tips.unshift("Pasted headers alone cannot prove the page was served over HTTPS — that is why the sample buttons also set the scheme.");
  }
  if (failed) tips.unshift(`Fix the ${failed} failing check(s) first; each one lists a copy-ready header line.`);

  return {
    empty: false, count, ignored, statusLine, score,
    band: gradeBand(score), findings, tips,
  };
}
