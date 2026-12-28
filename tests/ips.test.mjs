import { test } from "node:test";
import assert from "node:assert/strict";
import { aggregateIps, riskLevel, summariseIps } from "../js/ips.js";
import { SAMPLE_DETECTOR_EVENTS } from "../js/detectors.js";
import { sampleEvents } from "../js/data.js";

const DOC_IP = /^(192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}$/;

test("riskLevel bands are ordered and bounded", () => {
  assert.equal(riskLevel(0), "low");
  assert.equal(riskLevel(19), "low");
  assert.equal(riskLevel(20), "medium");
  assert.equal(riskLevel(45), "high");
  assert.equal(riskLevel(70), "critical");
  assert.equal(riskLevel(100), "critical");
});

test("simulated sample ranks brute-force, scan and probing sources on top", () => {
  const rows = aggregateIps([...SAMPLE_DETECTOR_EVENTS, ...sampleEvents]);
  for (const row of rows) assert.match(row.ip, DOC_IP);
  const topIps = rows.slice(0, 3).map((row) => row.ip).sort();
  assert.deepEqual(topIps, ["192.0.2.88", "198.51.100.7", "203.0.113.14"]);
  for (const row of rows.slice(0, 3)) {
    assert.ok(row.score >= 45, `${row.ip} should be high risk, got ${row.score}`);
    assert.ok(row.reasons.length >= 2, `${row.ip} needs plain-English reasons`);
  }
  // Sorted riskiest first.
  const scores = rows.map((row) => row.score);
  assert.deepEqual(scores, [...scores].sort((a, b) => b - a));
});

test("benign traffic scores low with no scary reasons", () => {
  const rows = aggregateIps(SAMPLE_DETECTOR_EVENTS);
  const benign = rows.find((row) => row.ip === "192.0.2.10");
  assert.equal(benign.score, 0);
  assert.equal(benign.level, "low");
  assert.deepEqual(benign.reasons, []);
});

test("every reason carries points and reasons explain the score", () => {
  const rows = aggregateIps([...SAMPLE_DETECTOR_EVENTS, ...sampleEvents]);
  for (const row of rows) {
    for (const reason of row.reasons) {
      assert.ok(reason.points > 0);
      assert.ok(reason.reason.length > 10);
    }
    const explained = Math.min(
      row.reasons.reduce((total, reason) => total + reason.points, 0),
      100,
    );
    assert.equal(row.score, explained);
  }
});

test("score is capped at 100 however noisy one source gets", () => {
  const noisy = Array.from({ length: 30 }, (_, index) => ({
    ip: "203.0.113.200",
    category: "Auth failure",
    status: 401,
    path: "/.env",
    port: 1000 + index,
    severity: "critical",
  }));
  const [row] = aggregateIps(noisy);
  assert.equal(row.score, 100);
  assert.equal(row.level, "critical");
});

test("feed-shaped and log-shaped events aggregate together", () => {
  const rows = aggregateIps([
    { source: "198.51.100.23", type: "Failed login burst", severity: "critical", status: "investigating" },
    { ip: "198.51.100.23", category: "Auth failure", status: 401, path: "/login", severity: "medium" },
    { ip: "—", category: "Unparsed", status: null },
  ]);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].total, 2);
  assert.equal(rows[0].authFailures, 2);
  assert.ok(rows[0].score >= 20);
});

test("empty and sourceless input stay safe", () => {
  assert.deepEqual(aggregateIps([]), []);
  assert.deepEqual(aggregateIps(null), []);
  assert.deepEqual(summariseIps([]), { sources: 0, highOrAbove: 0, top: null });
});

test("summariseIps counts sources and high-risk rows", () => {
  const rows = aggregateIps([...SAMPLE_DETECTOR_EVENTS, ...sampleEvents]);
  const summary = summariseIps(rows);
  assert.equal(summary.sources, rows.length);
  assert.equal(summary.highOrAbove, 3);
  assert.equal(summary.top.ip, rows[0].ip);
});
