import { test } from "node:test";
import assert from "node:assert/strict";
import {
  EXAMPLE_URLS,
  checkUrl,
  registrableDomain,
  riskBand,
} from "../js/phishing.js";

test("empty and invalid input are handled without a score panic", () => {
  const empty = checkUrl("   ");
  assert.equal(empty.empty, true);
  assert.equal(empty.score, 0);
  const invalid = checkUrl("http://");
  assert.equal(invalid.valid, false);
  assert.equal(invalid.band, "invalid");
});

test("invented safe example scores low, phishing example scores high", () => {
  const safe = checkUrl(EXAMPLE_URLS.safe);
  assert.equal(safe.valid, true);
  assert.equal(safe.host, "www.example.com");
  assert.equal(safe.domain, "example.com");
  assert.ok(safe.score < 10, `safe example scored ${safe.score}`);
  assert.equal(safe.band, "looks okay");

  const phishing = checkUrl(EXAMPLE_URLS.phishing);
  assert.ok(phishing.score >= 55, `phishing example scored ${phishing.score}`);
  assert.equal(phishing.band, "likely phishing");
  const ids = phishing.signals.map((signal) => signal.id);
  for (const expected of ["http", "brand-lookalike", "keywords"]) {
    assert.ok(ids.includes(expected), `missing signal ${expected}`);
  }
});

test("brand on its own domain is not flagged as a lookalike", () => {
  const result = checkUrl("https://accounts.google.com/login");
  assert.equal(result.domain, "google.com");
  assert.ok(!result.signals.some((signal) => signal.id === "brand-lookalike"));
  assert.ok(result.score < 10);
  assert.match(result.reasons[0], /google/);
});

test("brand in a subdomain of another domain is the classic trick", () => {
  const result = checkUrl("https://paypal.com.secure-check.example/login");
  assert.equal(result.domain, "secure-check.example");
  assert.ok(result.signals.some((signal) => signal.id === "brand-lookalike"));
  assert.ok(result.score >= 30);
});

test("lookalike spellings, IP hosts, @ trick and shorteners are caught", () => {
  assert.ok(
    checkUrl("https://paypa1.example/login").signals.some(
      (signal) => signal.id === "brand-lookalike",
    ),
  );
  assert.ok(
    checkUrl("http://203.0.113.14/login").signals.some(
      (signal) => signal.id === "ip-host",
    ),
  );
  assert.ok(
    checkUrl("https://example.com@evil.example/").signals.some(
      (signal) => signal.id === "at-trick",
    ),
  );
  const short = checkUrl("https://bit.ly/3xAmple");
  assert.ok(short.signals.some((signal) => signal.id === "shortener"));
  assert.equal(short.band, "be careful");
});

test("punycode, suspicious TLD, subdomains and encoding add points", () => {
  const result = checkUrl(
    "https://a.b.c.xn--paypl-7na.example.top/%76%65%72%69%66%79",
  );
  const ids = result.signals.map((signal) => signal.id);
  for (const expected of ["punycode", "tld", "subdomains", "encoding"]) {
    assert.ok(ids.includes(expected), `missing signal ${expected}`);
  }
  // Signal points always explain the score (capped at 100).
  const total = result.signals.reduce((sum, signal) => sum + signal.points, 0);
  assert.equal(result.score, Math.min(100, total));
  assert.ok(result.reasons.length >= result.signals.length);
  assert.ok(result.tips.length >= 1);
});

test("registrableDomain and riskBand behave at the edges", () => {
  assert.equal(registrableDomain("www.example.com"), "example.com");
  assert.equal(registrableDomain("www.sbi.co.in"), "sbi.co.in");
  assert.equal(registrableDomain("example.com"), "example.com");
  assert.equal(riskBand(0), "looks okay");
  assert.equal(riskBand(10), "be careful");
  assert.equal(riskBand(30), "suspicious");
  assert.equal(riskBand(55), "likely phishing");
  // Missing scheme still parses, but is flagged.
  const bare = checkUrl("www.example.com");
  assert.equal(bare.valid, true);
  assert.ok(bare.signals.some((signal) => signal.id === "no-scheme"));
});
