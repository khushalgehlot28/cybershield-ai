// CyberShield AI — Day 3: simulated live threat feed.
//
// Every event here is invented in the browser for learning. There is no
// real traffic, no real attacker and no network call: a small seeded
// random generator picks from defensive-security event templates and
// reserved documentation IP ranges (RFC 5737), so the stream is honest
// sample data that also happens to be reproducible in tests.

export const FEED_INTERVAL_MS = 2800;
export const FEED_MAX_EVENTS = 14;

// Documentation ranges only — these addresses can never be real hosts.
const DOC_PREFIXES = ["192.0.2.", "198.51.100.", "203.0.113."];

// Defensive observations a SOC analyst might triage. Wording describes
// what was *detected*, never how to perform an attack.
export const EVENT_TEMPLATES = [
  { type: "Failed login burst", severity: "high", status: "investigating" },
  { type: "Port scan pattern", severity: "medium", status: "monitoring" },
  { type: "404 probing", severity: "low", status: "monitoring" },
  { type: "Suspicious user-agent", severity: "medium", status: "monitoring" },
  { type: "Impossible travel login", severity: "critical", status: "investigating" },
  { type: "New device sign-in", severity: "low", status: "closed" },
  { type: "Repeated password-reset requests", severity: "medium", status: "investigating" },
  { type: "Outdated TLS client seen", severity: "low", status: "closed" },
];

// Small deterministic PRNG (mulberry32) so tests can assert exact output
// while the page still feels like a live stream.
export function seededRandom(seed) {
  let state = seed >>> 0;
  return function next() {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function pick(random, items) {
  return items[Math.floor(random() * items.length)];
}

function formatTime(date) {
  return date.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

// Build one simulated event. `sequence` keeps IDs unique and ordered;
// `now` is injected so tests do not depend on the wall clock.
export function generateEvent(sequence, random, now = new Date()) {
  const template = pick(random, EVENT_TEMPLATES);
  const source = `${pick(random, DOC_PREFIXES)}${1 + Math.floor(random() * 254)}`;
  return {
    id: `EVT-${1000 + sequence}`,
    time: formatTime(now),
    type: template.type,
    severity: template.severity,
    source,
    status: template.status,
    simulated: true,
  };
}

// Prepend the newest event and cap the list so a long-running demo tab
// never grows without bound. Returns a new array (no mutation).
export function pushEvent(events, event, max = FEED_MAX_EVENTS) {
  return [event, ...events].slice(0, max);
}
