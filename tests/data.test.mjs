import { test } from "node:test";
import assert from "node:assert/strict";
import { sampleEvents, summariseEvents, DATA_NOTICE } from "../js/data.js";

test("sample data is honestly labelled as simulated", () => {
  assert.match(DATA_NOTICE, /Simulated sample data/);
});

test("sample sources use documentation IP ranges only", () => {
  for (const event of sampleEvents) {
    assert.match(event.source, /^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)/);
  }
});

test("summariseEvents counts totals, open events and severities", () => {
  const summary = summariseEvents(sampleEvents);
  assert.equal(summary.total, 5);
  assert.equal(summary.open, 4);
  assert.deepEqual(summary.bySeverity, { low: 1, medium: 2, high: 1, critical: 1 });
});

test("summariseEvents weights the demo risk score by severity", () => {
  assert.equal(summariseEvents(sampleEvents).riskScore, 1 + 3 + 3 + 6 + 10);
  assert.equal(summariseEvents([]).riskScore, 0);
});
