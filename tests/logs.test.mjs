import { test } from "node:test";
import assert from "node:assert/strict";
import {
  MAX_LOG_LINES,
  SAMPLE_LOG,
  escapeHtml,
  parseLogLine,
  parseLogs,
  summariseLogs,
} from "../js/logs.js";

test("sample log uses documentation IPs only and parses most lines", () => {
  const ips = SAMPLE_LOG.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g) ?? [];
  assert.ok(ips.length > 0);
  for (const ip of ips) {
    assert.match(ip, /^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)/);
  }
  const result = parseLogs(SAMPLE_LOG);
  assert.equal(result.totalLines, 10);
  assert.equal(result.unparsed, 1);
  assert.equal(result.truncated, false);
});

test("parseLogLine reads Apache combined format and flags probes", () => {
  const event = parseLogLine(
    '198.51.100.7 - - [24/Dec/2026:09:14:44 +0530] "GET /.env HTTP/1.1" 404 153 "-" "sqlmap/1.8"',
    3,
  );
  assert.equal(event.ip, "198.51.100.7");
  assert.equal(event.method, "GET");
  assert.equal(event.status, 404);
  assert.equal(event.category, "Suspicious path probe");
  assert.equal(event.severity, "high");
});

test("parseLogLine classifies auth failure, success and 404", () => {
  const auth = parseLogLine('203.0.113.14 - - [24/Dec/2026:09:12:01 +0530] "POST /login HTTP/1.1" 401 512 "-" "Mozilla/5.0"');
  assert.equal(auth.category, "Auth failure");
  const ok = parseLogLine('192.0.2.10 - - [24/Dec/2026:09:16:20 +0530] "GET /dashboard HTTP/1.1" 200 4210 "-" "Mozilla/5.0"');
  assert.equal(ok.category, "Successful request");
  const missing = parseLogLine('192.0.2.88 - - [24/Dec/2026:09:15:02 +0530] "GET /old-admin HTTP/1.1" 404 153 "-" "Mozilla/5.0"');
  assert.equal(missing.category, "Not found (404)");
});

test("parseLogLine reads simple ISO-time auth lines", () => {
  const event = parseLogLine("2026-12-24T09:20:05Z WARN auth failed login ip=203.0.113.52 user=demo");
  assert.equal(event.ip, "203.0.113.52");
  assert.equal(event.category, "Auth failure");
});

test("unrecognised and empty lines are handled honestly", () => {
  assert.equal(parseLogLine("   "), null);
  const event = parseLogLine("hello world");
  assert.equal(event.category, "Unparsed");
  assert.match(event.reason, /not recognised/i);
});

test("summariseLogs counts categories, flagged events and top IPs", () => {
  const { events } = parseLogs(SAMPLE_LOG);
  const summary = summariseLogs(events);
  assert.equal(summary.total, 10);
  assert.equal(summary.authFailures, 3);
  assert.equal(summary.flagged, 2);
  assert.equal(summary.topIps[0].count, 2); // tie broken alphabetically for determinism
  assert.ok(summary.topIps.some((row) => row.ip === "203.0.113.14" && row.count === 2));
});

test("parseLogs caps very large pastes and escapeHtml neutralises markup", () => {
  const big = Array.from({ length: MAX_LOG_LINES + 5 }, () => "x").join("\n");
  const result = parseLogs(big);
  assert.equal(result.truncated, true);
  assert.equal(result.events.length, MAX_LOG_LINES);
  assert.equal(escapeHtml('<img src=x onerror="1">'), "&lt;img src=x onerror=&quot;1&quot;&gt;");
});
