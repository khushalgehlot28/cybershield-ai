import { test } from "node:test";
import assert from "node:assert/strict";
import {
  characterClasses,
  checkPassword,
  estimateEntropyBits,
  strengthBand,
} from "../js/password.js";

test("empty password scores zero with a helpful tip", () => {
  const result = checkPassword("");
  assert.equal(result.score, 0);
  assert.equal(result.band, "empty");
  assert.equal(result.entropyBits, 0);
  assert.ok(result.tips.length >= 1);
  assert.equal(checkPassword(undefined).score, 0);
});

test("common passwords are capped very weak, including leetspeak", () => {
  for (const weak of ["password", "123456", "qwerty", "p@ssw0rd"]) {
    const result = checkPassword(weak);
    assert.ok(result.score <= 10, `${weak} scored ${result.score}`);
    assert.equal(result.band, "very weak");
    assert.ok(result.reasons.some((r) => /common/i.test(r)));
    assert.equal(result.checks.find((c) => c.id === "common").passed, false);
  }
});

test("short single-class passwords stay weak with plain reasons", () => {
  const result = checkPassword("abc");
  assert.ok(result.score <= 30);
  assert.ok(result.reasons.some((r) => /shorter than 8/i.test(r)));
  assert.ok(result.tips.some((t) => /12 characters/i.test(t)));
});

test("sequences, repeats and years are spotted and explained", () => {
  assert.ok(checkPassword("Xqwerty!92Z").reasons.some((r) => /qwert/i.test(r)));
  assert.ok(checkPassword("Zebra9876!x").reasons.some((r) => /9876/.test(r)));
  assert.ok(checkPassword("Sunnyaaa!42x").reasons.some((r) => /same character/i.test(r)));
  assert.ok(checkPassword("BlueSky2024!x").reasons.some((r) => /year/i.test(r)));
  const patterned = checkPassword("Xqwerty!92Z");
  assert.equal(patterned.checks.find((c) => c.id === "patterns").passed, false);
});

test("a long mixed passphrase scores strong with higher entropy", () => {
  const strong = checkPassword("Correct horse battery staple 42!");
  const weak = checkPassword("Password1");
  assert.ok(strong.score >= 85, `passphrase scored ${strong.score}`);
  assert.equal(strong.band, "very strong");
  assert.ok(strong.entropyBits > weak.entropyBits + 40);
  assert.ok(strong.checks.every((c) => c.passed));
  assert.ok(strong.tips.some((t) => /two-factor/i.test(t)));
});

test("character classes and entropy estimate behave sensibly", () => {
  assert.deepEqual(
    (({ lower, upper, digit, symbol, space, count }) => ({ lower, upper, digit, symbol, space, count }))(
      characterClasses("Ab1! x"),
    ),
    { lower: true, upper: true, digit: true, symbol: true, space: true, count: 5 },
  );
  assert.equal(characterClasses("abc").count, 1);
  assert.ok(estimateEntropyBits("Ab1!Ab1!Ab1!") > estimateEntropyBits("abc"));
  assert.equal(estimateEntropyBits(""), 0);
  assert.equal(strengthBand(10), "very weak");
  assert.equal(strengthBand(90), "very strong");
});
