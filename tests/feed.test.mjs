import { test } from "node:test";
import assert from "node:assert/strict";
import {
  EVENT_TEMPLATES,
  FEED_MAX_EVENTS,
  generateEvent,
  pushEvent,
  seededRandom,
} from "../js/feed.js";

const fixedNow = new Date("2026-12-22T10:15:00");

test("seeded feed is deterministic for tests", () => {
  const a = generateEvent(6, seededRandom(42), fixedNow);
  const b = generateEvent(6, seededRandom(42), fixedNow);
  assert.deepEqual(a, b);
  assert.equal(a.id, "EVT-1006");
  assert.equal(a.simulated, true);
});

test("generated events use documentation IPs and known severities only", () => {
  const random = seededRandom(7);
  const severities = new Set(["low", "medium", "high", "critical"]);
  for (let seq = 1; seq <= 200; seq += 1) {
    const event = generateEvent(seq, random, fixedNow);
    assert.match(event.source, /^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)\d{1,3}$/);
    assert.ok(severities.has(event.severity), event.severity);
    assert.ok(EVENT_TEMPLATES.some((t) => t.type === event.type));
  }
});

test("pushEvent prepends newest first and caps the feed", () => {
  let events = [];
  const random = seededRandom(1);
  for (let seq = 1; seq <= FEED_MAX_EVENTS + 5; seq += 1) {
    events = pushEvent(events, generateEvent(seq, random, fixedNow));
  }
  assert.equal(events.length, FEED_MAX_EVENTS);
  assert.equal(events[0].id, `EVT-${1000 + FEED_MAX_EVENTS + 5}`);
});

test("pushEvent does not mutate the previous list", () => {
  const before = [generateEvent(1, seededRandom(3), fixedNow)];
  const after = pushEvent(before, generateEvent(2, seededRandom(3), fixedNow));
  assert.equal(before.length, 1);
  assert.equal(after.length, 2);
});
