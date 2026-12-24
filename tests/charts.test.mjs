import { test } from "node:test";
import assert from "node:assert/strict";
import { sampleEvents } from "../js/data.js";
import {
  chartInsight,
  severityDonut,
  topSeverity,
  typeBreakdown,
} from "../js/charts.js";

test("typeBreakdown groups by type, busiest first, with severity split", () => {
  const rows = typeBreakdown(sampleEvents);
  assert.equal(rows[0].type, "Failed login burst");
  assert.equal(rows[0].count, 2);
  assert.equal(rows[0].percent, 40);
  assert.equal(rows[0].barPercent, 100);
  assert.deepEqual(rows[0].bySeverity, { low: 0, medium: 0, high: 1, critical: 1 });
  assert.equal(rows[0].topSeverity, "critical");
  assert.equal(rows[0].urgent, 2);
  // Every event is counted exactly once across the rows.
  assert.equal(rows.reduce((sum, row) => sum + row.count, 0), sampleEvents.length);
  // Single-count types get a bar half the length of the busiest type.
  assert.ok(rows.slice(1).every((row) => row.barPercent === 50));
});

test("typeBreakdown is safe and stable on empty / tied input", () => {
  assert.deepEqual(typeBreakdown([]), []);
  const tied = typeBreakdown([
    { type: "Port scan pattern", severity: "medium" },
    { type: "404 probing", severity: "low" },
  ]);
  assert.deepEqual(tied.map((row) => row.type), ["404 probing", "Port scan pattern"]);
});

test("severityDonut segments cover the whole circle in severity order", () => {
  const segments = severityDonut(sampleEvents);
  assert.deepEqual(segments.map((s) => s.severity), ["critical", "high", "medium", "low"]);
  assert.deepEqual(segments.map((s) => s.count), [1, 1, 2, 1]);
  assert.deepEqual(segments.map((s) => s.percent), [20, 20, 40, 20]);
  const totalDash = segments.reduce((sum, s) => sum + s.dash, 0);
  assert.ok(Math.abs(totalDash - 100) < 0.01, `dash total ${totalDash}`);
  // Each segment starts where the previous one ended.
  assert.equal(segments[0].offset, 0);
  assert.equal(segments[1].offset, -20);
  assert.equal(segments[2].offset, -40);
  assert.equal(segments[3].offset, -80);
  assert.ok(severityDonut([]).every((s) => s.count === 0 && s.dash === 0));
});

test("chartInsight summarises the busiest type and urgent share", () => {
  assert.deepEqual(chartInsight(sampleEvents), {
    busiestType: "Failed login burst",
    busiestCount: 2,
    busiestPercent: 40,
    urgentCount: 2,
    urgentPercent: 40,
    total: 5,
  });
  assert.equal(chartInsight([]), null);
});

test("topSeverity reports the most serious severity present", () => {
  assert.equal(topSeverity(sampleEvents), "critical");
  assert.equal(topSeverity([{ severity: "low" }, { severity: "medium" }]), "medium");
  assert.equal(topSeverity([]), null);
});
