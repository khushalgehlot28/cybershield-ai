import { test } from "node:test";
import assert from "node:assert/strict";
import {
  DETECTOR_RULES,
  SAMPLE_DETECTOR_EVENTS,
  detectBruteForce,
  detectNotFoundProbing,
  detectPortScan,
  runDetectors,
  summariseDetectors,
} from "../js/detectors.js";
import { parseLogs } from "../js/logs.js";

test("detector rules declare honest thresholds for all three patterns", () => {
  assert.deepEqual(
    DETECTOR_RULES.map((rule) => rule.id),
    ["brute-force", "port-scan", "not-found-probing"],
  );
  for (const rule of DETECTOR_RULES) {
    assert.ok(rule.threshold >= 2);
    assert.match(rule.recommendation, /\w/);
  }
});

test("simulated sample uses documentation IPs only", () => {
  for (const event of SAMPLE_DETECTOR_EVENTS) {
    assert.match(event.ip, /^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)/);
  }
});

test("brute-force detector fires at the threshold, not below it", () => {
  const failures = (n) =>
    Array.from({ length: n }, () => ({ ip: "203.0.113.14", category: "Auth failure", status: 401, path: "/login" }));
  assert.deepEqual(detectBruteForce(failures(4)), []);
  const [alert] = detectBruteForce(failures(5));
  assert.equal(alert.source, "203.0.113.14");
  assert.equal(alert.count, 5);
  assert.equal(alert.severity, "high");
  // A much bigger burst escalates.
  assert.equal(detectBruteForce(failures(10))[0].severity, "critical");
});

test("port-scan detector counts distinct ports, not raw events", () => {
  const samePort = Array.from({ length: 9 }, () => ({ ip: "198.51.100.7", port: 443 }));
  assert.deepEqual(detectPortScan(samePort), []);
  const scan = [21, 22, 23, 25, 53, 80].map((port) => ({ ip: "198.51.100.7", port }));
  const [alert] = detectPortScan(scan);
  assert.equal(alert.distinct, 6);
  assert.deepEqual(alert.distinctValues, [21, 22, 23, 25, 53, 80]);
});

test("404-probing detector needs distinct missing paths", () => {
  const repeat = Array.from({ length: 6 }, () => ({ ip: "192.0.2.88", status: 404, path: "/favicon.ico" }));
  assert.deepEqual(detectNotFoundProbing(repeat), []);
  const probing = ["/.env", "/wp-admin", "/.git/config", "/backup.zip", "/phpmyadmin"].map(
    (path) => ({ ip: "192.0.2.88", status: 404, path }),
  );
  const [alert] = detectNotFoundProbing(probing);
  assert.equal(alert.distinct, 5);
  assert.ok(alert.distinctValues.includes("/.env"));
});

test("runDetectors fires each rule once on the simulated sample, worst first", () => {
  const alerts = runDetectors(SAMPLE_DETECTOR_EVENTS);
  assert.equal(alerts.length, 3);
  assert.deepEqual(
    [...alerts.map((alert) => alert.ruleId)].sort(),
    ["brute-force", "not-found-probing", "port-scan"],
  );
  assert.equal(alerts[0].ruleId, "brute-force"); // high severity leads
  const summary = summariseDetectors(alerts);
  assert.equal(summary.total, 3);
  assert.equal(summary.sources, 3);
});

test("detectors stay quiet on benign and empty input", () => {
  assert.deepEqual(runDetectors([]), []);
  assert.deepEqual(runDetectors(null), []);
  const benign = [
    { ip: "192.0.2.10", category: "Successful request", status: 200, path: "/dashboard", port: 443 },
    { ip: "192.0.2.10", category: "Auth failure", status: 401, path: "/login", port: 443 },
  ];
  assert.deepEqual(runDetectors(benign), []);
  assert.equal(summariseDetectors([]).total, 0);
});

test("detectors also run on Day 5 parsed log events", () => {
  const lines = Array.from(
    { length: 5 },
    (_, i) =>
      `203.0.113.14 - - [25/Dec/2026:09:12:0${i} +0530] "POST /login HTTP/1.1" 401 512 "-" "Mozilla/5.0"`,
  ).join("\n");
  const { events } = parseLogs(lines);
  const alerts = runDetectors(events);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].ruleId, "brute-force");
  assert.equal(alerts[0].count, 5);
});
