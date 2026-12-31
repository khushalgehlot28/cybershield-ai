import { test } from "node:test";
import assert from "node:assert/strict";
import {
  SAMPLE_TARGETS,
  checkHeaders,
  gradeBand,
  parseHeaders,
} from "../js/headers.js";

test("parseHeaders reads name: value lines, status line, duplicates, junk", () => {
  const { headers, statusLine, ignored } = parseHeaders(
    "HTTP/2 200\r\nX-Test: one\nset-cookie: a=1\nSet-Cookie: b=2\nnot a header\n\n",
  );
  assert.equal(statusLine, "HTTP/2 200");
  assert.deepEqual(headers["x-test"], ["one"]);
  assert.deepEqual(headers["set-cookie"], ["a=1", "b=2"]);
  assert.equal(ignored, 1);
});

test("well-configured invented sample scores 100 and passes every check", () => {
  const result = checkHeaders(SAMPLE_TARGETS.good.headers, {
    scheme: SAMPLE_TARGETS.good.scheme,
  });
  assert.equal(result.score, 100);
  assert.equal(result.band, "well configured");
  assert.ok(result.findings.every((f) => f.status === "pass" && f.points === f.max));
  assert.equal(
    result.findings.reduce((n, f) => n + f.max, 0),
    100,
    "check weights must add up to 100",
  );
});

test("poorly-configured invented sample scores low with fixes listed", () => {
  const result = checkHeaders(SAMPLE_TARGETS.poor.headers, {
    scheme: SAMPLE_TARGETS.poor.scheme,
  });
  assert.ok(result.score <= 10, `expected low score, got ${result.score}`);
  assert.equal(result.band, "poorly configured");
  const byId = Object.fromEntries(result.findings.map((f) => [f.id, f]));
  assert.equal(byId.hsts.status, "fail"); // plain http
  assert.equal(byId.csp.status, "fail");
  assert.equal(byId.cookies.status, "fail"); // no Secure/HttpOnly/SameSite
  assert.match(byId.leaks.detail, /Apache\/2\.4\.49/);
  for (const f of result.findings.filter((x) => x.status !== "pass")) {
    assert.ok(f.fix.length > 0, `${f.id} must carry a fix snippet`);
  }
});

test("weak CSP and short HSTS are downgraded, not passed", () => {
  const result = checkHeaders(
    [
      "strict-transport-security: max-age=3600",
      "content-security-policy: default-src * 'unsafe-inline' 'unsafe-eval'",
      "x-content-type-options: nosniff",
    ].join("\n"),
    { scheme: "https" },
  );
  const byId = Object.fromEntries(result.findings.map((f) => [f.id, f]));
  assert.equal(byId.hsts.status, "warn");
  assert.equal(byId.csp.status, "warn");
  assert.match(byId.csp.detail, /unsafe-inline/);
  assert.equal(byId.xcto.status, "pass");
});

test("frame-ancestors counts as clickjacking protection", () => {
  const result = checkHeaders(
    "content-security-policy: default-src 'self'; frame-ancestors 'none'",
    { scheme: "https" },
  );
  const framing = result.findings.find((f) => f.id === "framing");
  assert.equal(framing.status, "pass");
});

test("empty input is honest, and samples only use reserved .example names", () => {
  const empty = checkHeaders("   \n  ");
  assert.equal(empty.empty, true);
  assert.equal(empty.score, 0);
  for (const sample of Object.values(SAMPLE_TARGETS)) {
    assert.match(sample.label, /\.example/);
    assert.doesNotMatch(sample.headers, /https?:\/\//);
  }
  assert.equal(gradeBand(85), "well configured");
  assert.equal(gradeBand(0), "poorly configured");
});
