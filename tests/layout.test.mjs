import { test } from "node:test";
import assert from "node:assert/strict";
import {
  CURRENT_DAY,
  LIVE_URL,
  NAV_ITEMS,
  demoHealth,
  kpiCards,
  sampleEvents,
  severityBreakdown,
} from "../js/data.js";

test("Day 12 sidebar lists SOC sections with honest future-day badges", () => {
  assert.equal(CURRENT_DAY, 12);
  assert.match(LIVE_URL, /^https:\/\/cybershield-ai-[a-z0-9-]+\.vercel\.app$/);
  const labels = NAV_ITEMS.map((item) => item.label);
  for (const expected of ["Overview", "Threat feed", "Log analyser", "Detectors", "Incidents"]) {
    assert.ok(labels.includes(expected), `missing nav item: ${expected}`);
  }
  // Sections not built yet must declare a future day, never pretend to exist.
  const feed = NAV_ITEMS.find((item) => item.id === "events");
  assert.equal(feed.day, 3);
  const charts = NAV_ITEMS.find((item) => item.id === "charts");
  assert.equal(charts.day, 4);
  assert.equal(charts.href, "#charts");
  const logs = NAV_ITEMS.find((item) => item.id === "logs");
  assert.equal(logs.day, 5);
  assert.equal(logs.href, "#logs");
  const detectors = NAV_ITEMS.find((item) => item.id === "detectors");
  assert.equal(detectors.day, 6);
  assert.equal(detectors.href, "#detectors");
  const ips = NAV_ITEMS.find((item) => item.id === "ips");
  assert.equal(ips.day, 8);
  assert.equal(ips.href, "#ips");
  const password = NAV_ITEMS.find((item) => item.id === "password");
  assert.equal(password.day, 9);
  assert.equal(password.href, "#password");
  const phishing = NAV_ITEMS.find((item) => item.id === "phishing");
  assert.equal(phishing.day, 10);
  assert.equal(phishing.href, "#phishing");
  const headers = NAV_ITEMS.find((item) => item.id === "headers");
  assert.equal(headers.day, 11);
  assert.equal(headers.href, "#headers");
  const incidents = NAV_ITEMS.find((item) => item.id === "incidents");
  assert.equal(incidents.day, 12);
  assert.equal(incidents.href, "#incidents");
  for (const item of NAV_ITEMS) {
    assert.match(item.href, /^#/);
    assert.ok(Number.isInteger(item.day) && item.day >= 1 && item.day <= 30);
  }
});

test("severityBreakdown returns ordered counts and percents", () => {
  assert.deepEqual(severityBreakdown(sampleEvents), [
    { severity: "critical", count: 1, percent: 20 },
    { severity: "high", count: 1, percent: 20 },
    { severity: "medium", count: 2, percent: 40 },
    { severity: "low", count: 1, percent: 20 },
  ]);
  assert.ok(severityBreakdown([]).every((row) => row.count === 0 && row.percent === 0));
});

test("kpiCards derives the four overview cards from sample events", () => {
  const cards = kpiCards(sampleEvents);
  assert.equal(cards.length, 4);
  assert.deepEqual(cards.map((card) => card.value), [5, 4, 2, 23]);
  assert.match(cards[0].hint, /simulated/i);
});

test("demo health panel labels unbuilt systems honestly", () => {
  assert.ok(demoHealth.length >= 3);
  const unbuilt = demoHealth.filter((item) => item.state === "Not built yet");
  assert.ok(unbuilt.length >= 1);
  for (const item of demoHealth) assert.ok(["green", "amber", "red"].includes(item.tone));
});
