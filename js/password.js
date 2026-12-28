// CyberShield AI — Day 9: password strength checker (pure logic).
// Defensive, educational, and local-only by design: this module only
// inspects the string it is handed, in memory. It makes no network
// calls, stores nothing, and never logs the password. The UI says the
// same plainly, and still advises testing a similar password rather
// than one you actually use elsewhere.
//
// Scoring is transparent, not a black box: length and character
// variety add points, well-known passwords and predictable patterns
// take them away, and every result carries plain-English reasons and
// tips so the user can see exactly what to fix.

// A small built-in list of passwords that appear again and again in
// public breach corpora. Deliberately short — this is a teaching
// demo, not a breach database, and it never checks a real service.
export const COMMON_PASSWORDS = new Set([
  "password", "password1", "password123", "123456", "123456789",
  "12345678", "12345", "1234567", "qwerty", "qwerty123", "abc123",
  "111111", "123123", "admin", "letmein", "welcome", "monkey",
  "dragon", "football", "iloveyou", "sunshine", "princess", "login",
  "passw0rd", "starwars", "whatever", "freedom", "trustno1",
  "india123", "cricket", "khushal", "gehlot", "jodhpur", "jaipur",
]);

const KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"];
const ALPHABET = "abcdefghijklmnopqrstuvwxyz";

// Undo the most common letter-for-symbol swaps so "p@ssw0rd" is
// recognised as the common password it really is.
function deLeet(text) {
  return text
    .toLowerCase()
    .replaceAll("@", "a")
    .replaceAll("0", "o")
    .replaceAll("1", "i")
    .replaceAll("3", "e")
    .replaceAll("$", "s")
    .replaceAll("5", "s")
    .replaceAll("!", "i");
}

export function characterClasses(password) {
  const classes = {
    lower: /[a-z]/.test(password),
    upper: /[A-Z]/.test(password),
    digit: /[0-9]/.test(password),
    symbol: /[^A-Za-z0-9\s]/.test(password),
    space: /\s/.test(password),
  };
  classes.count = Object.values(classes).filter(Boolean).length;
  return classes;
}

// Rough entropy estimate: length × log2(pool size), then discounted
// for predictable structure. It is an estimate for learning, not a
// guarantee — the UI labels it that way.
export function estimateEntropyBits(password, penaltyBits = 0) {
  if (!password) return 0;
  const classes = characterClasses(password);
  let pool = 0;
  if (classes.lower) pool += 26;
  if (classes.upper) pool += 26;
  if (classes.digit) pool += 10;
  if (classes.symbol) pool += 33;
  if (classes.space) pool += 1;
  if (pool <= 1) return 0;
  const raw = password.length * Math.log2(pool);
  return Math.max(0, Math.round(raw - penaltyBits));
}

function hasSequence(password) {
  const lower = password.toLowerCase();
  const runs = [...KEYBOARD_ROWS, ALPHABET, [...ALPHABET].reverse().join("")];
  for (const size of [8, 7, 6, 5, 4]) {
    for (const run of runs) {
      for (let i = 0; i + size <= run.length; i += 1) {
        if (lower.includes(run.slice(i, i + size))) return run.slice(i, i + size);
      }
    }
  }
  // Descending digit runs such as 9876 are not in the rows above.
  for (let i = 0; i + 4 <= password.length; i += 1) {
    const chunk = password.slice(i, i + 4);
    if (/^\d{4}$/.test(chunk)) {
      const digits = [...chunk].map(Number);
      if (digits.every((d, j) => j === 0 || d === digits[j - 1] - 1)) return chunk;
    }
  }
  return null;
}

function hasRepeat(password) {
  if (/(.)\1\1/.test(password)) return "same character three or more times in a row";
  const lower = password.toLowerCase();
  for (let size = 2; size <= 4; size += 1) {
    for (let i = 0; i + size * 2 <= lower.length; i += 1) {
      const chunk = lower.slice(i, i + size);
      if (lower.slice(i + size, i + size * 2) === chunk) {
        return `the pattern "${chunk}" repeated back to back`;
      }
    }
  }
  return null;
}

export function strengthBand(score) {
  if (score <= 0) return "empty";
  if (score < 25) return "very weak";
  if (score < 45) return "weak";
  if (score < 65) return "fair";
  if (score < 85) return "strong";
  return "very strong";
}

export function checkPassword(password) {
  const value = typeof password === "string" ? password : "";
  const classes = characterClasses(value);
  const reasons = [];
  const tips = [];
  let penaltyBits = 0;
  let cap = 100;

  if (!value) {
    return {
      length: 0, score: 0, band: "empty", entropyBits: 0,
      classes, checks: [], reasons: [], tips: ["Type a password to check it — it never leaves this page."],
    };
  }

  const lowered = value.toLowerCase();
  const deLeeted = deLeet(value);
  const isCommon = COMMON_PASSWORDS.has(lowered) || COMMON_PASSWORDS.has(deLeeted);
  const containsCommon = !isCommon && [...COMMON_PASSWORDS].some(
    (common) => common.length >= 5 && (lowered.includes(common) || deLeeted.includes(common)),
  );
  const sequence = hasSequence(value);
  const repeat = hasRepeat(value);
  const hasYear = /(?:19|20)\d{2}/.test(value);
  const onlyOneClass = classes.count === 1;

  // --- Score: length first (it matters most), then variety. ---
  let score = 0;
  score += Math.min(45, value.length * 3); // 15+ characters maxes this out
  score += classes.count * 8; // up to 40 for all five classes
  if (value.length >= 12) score += 10;
  if (value.length >= 16) score += 5;

  if (isCommon) {
    cap = 10;
    penaltyBits += 40;
    reasons.push("This is one of the most common passwords in the world — attackers try it first.");
    tips.push("Never use a password from a “most common” list, even with symbols swapped in.");
  } else if (containsCommon) {
    score -= 20;
    penaltyBits += 18;
    reasons.push("It contains a very common password or word inside it.");
    tips.push("Drop the familiar word — adding numbers around it does not hide it.");
  }
  if (sequence) {
    score -= 15;
    penaltyBits += 14;
    reasons.push(`It contains the predictable run “${sequence}”.`);
    tips.push("Avoid keyboard walks and alphabet/number runs like qwerty, abcd or 1234.");
  }
  if (repeat) {
    score -= 12;
    penaltyBits += 10;
    reasons.push(`It uses ${repeat}.`);
    tips.push("Avoid repeating characters or chunks — they add length without adding strength.");
  }
  if (hasYear) {
    score -= 8;
    penaltyBits += 8;
    reasons.push("It contains what looks like a year — birth years and current years are guessed early.");
    tips.push("Leave years and dates out; they are easy to guess from a profile.");
  }
  if (onlyOneClass) {
    score -= 10;
    reasons.push("It uses only one kind of character.");
  }
  if (value.length < 8) {
    cap = Math.min(cap, 30);
    reasons.push("It is shorter than 8 characters, so it can be brute-forced quickly.");
    tips.push("Make it at least 12 characters — a short phrase beats a short jumble.");
  } else if (value.length < 12) {
    tips.push("Aim for 12+ characters; length helps more than extra symbols.");
  }
  if (!classes.upper) tips.push("Add an uppercase letter somewhere unexpected — not just the first letter.");
  if (!classes.digit) tips.push("Add a digit that is not a year or a simple 1 at the end.");
  if (!classes.symbol) tips.push("Add a symbol, or use spaces between words in a passphrase.");
  if (classes.count >= 4 && value.length >= 12 && !isCommon) {
    reasons.push("Good length with a mix of character types — that combination is what makes guessing slow.");
  }
  if (value.length >= 16 && !sequence && !repeat && !isCommon) {
    reasons.push("At 16+ characters without obvious patterns, this is passphrase territory — the strongest easy option.");
  }
  if (!tips.length) {
    tips.push("Use a different password like this for every account, and turn on two-factor authentication.");
  }

  score = Math.max(1, Math.min(cap, Math.round(score)));
  const entropyBits = estimateEntropyBits(value, penaltyBits);

  const checks = [
    { id: "length", label: "At least 12 characters", passed: value.length >= 12, detail: `${value.length} character${value.length === 1 ? "" : "s"}` },
    { id: "lower", label: "Lowercase letters", passed: classes.lower, detail: classes.lower ? "present" : "missing" },
    { id: "upper", label: "Uppercase letters", passed: classes.upper, detail: classes.upper ? "present" : "missing" },
    { id: "digit", label: "Digits", passed: classes.digit, detail: classes.digit ? "present" : "missing" },
    { id: "symbol", label: "Symbols or spaces", passed: classes.symbol || classes.space, detail: classes.symbol || classes.space ? "present" : "missing" },
    { id: "common", label: "Not a common password", passed: !isCommon && !containsCommon, detail: isCommon ? "on the common list" : containsCommon ? "contains a common word" : "not on the built-in list" },
    { id: "patterns", label: "No obvious patterns", passed: !sequence && !repeat && !hasYear, detail: sequence || repeat || (hasYear ? "year-like number" : "none spotted") },
  ];

  return {
    length: value.length,
    score,
    band: strengthBand(score),
    entropyBits,
    classes,
    checks,
    reasons,
    tips: [...new Set(tips)].slice(0, 4),
  };
}
