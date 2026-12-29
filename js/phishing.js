// CyberShield AI — Day 10: phishing URL checker (pure logic).
// Defensive, educational, and local-only by design: this module only
// reads the characters of the URL it is handed. It never fetches,
// opens, visits, resolves, sends, or stores the URL — parsing with
// the built-in URL constructor is offline string handling, not a
// network request. The UI says the same plainly, and never renders
// the pasted URL as a clickable link.
//
// Scoring is transparent, not a black box: every suspicious signal
// adds named points and carries a plain-English reason, so the user
// learns what to look for. A low score is NOT proof a link is safe —
// this checker cannot see where a link really leads or who sent it.

// Well-known brands phishers imitate, with their real domains. A brand
// name appearing anywhere except on one of its own domains is the
// classic lookalike trick ("paypal" in a subdomain or path proves
// nothing — only the registrable domain is the real destination).
export const BRAND_DOMAINS = {
  paypal: ["paypal.com"],
  google: ["google.com", "google.co.in"],
  microsoft: ["microsoft.com", "live.com", "office.com"],
  apple: ["apple.com", "icloud.com"],
  amazon: ["amazon.in", "amazon.com"],
  netflix: ["netflix.com"],
  facebook: ["facebook.com", "fb.com"],
  instagram: ["instagram.com"],
  whatsapp: ["whatsapp.com"],
  sbi: ["sbi.co.in", "onlinesbi.sbi"],
  hdfc: ["hdfcbank.com"],
  icici: ["icicibank.com"],
  axis: ["axisbank.com"],
  paytm: ["paytm.com"],
  phonepe: ["phonepe.com"],
  irctc: ["irctc.co.in"],
};

// Shorteners hide the real destination until you click.
export const URL_SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "cutt.ly",
  "shorturl.at", "is.gd", "ow.ly", "tiny.cc", "rebrand.ly",
]);

// Cheap TLDs that show up again and again in throwaway phishing kits.
// A TLD alone proves nothing — it only adds a few points.
export const SUSPICIOUS_TLDS = new Set([
  "zip", "mov", "top", "xyz", "click", "loan", "work", "rest",
  "quest", "buzz", "cfd", "sbs", "icu", "gq", "tk", "ml", "ga",
]);

const URGENCY_KEYWORDS = [
  "login", "verify", "secure", "account", "update", "confirm",
  "unlock", "suspended", "kyc", "otp", "reward", "prize", "claim",
  "wallet", "banking", "password", "signin", "alert",
];

// Invented examples only. `.example` is a reserved TLD that can never
// be a real site, and example.com is reserved for documentation.
export const EXAMPLE_URLS = {
  safe: "https://www.example.com/",
  phishing:
    "http://paypal-secure-login.verify-account.example/login?confirm=password",
};

export function riskBand(score) {
  if (score < 10) return "looks okay";
  if (score < 30) return "be careful";
  if (score < 55) return "suspicious";
  return "likely phishing";
}

// Undo the classic letter swaps so "paypa1", "g00gle" and
// "rnicrosoft" are recognised as the brands they imitate.
function deLookalike(text) {
  return text
    .toLowerCase()
    .replaceAll("0", "o")
    .replaceAll("1", "l")
    .replaceAll("3", "e")
    .replaceAll("5", "s")
    .replaceAll("@", "a")
    .replaceAll("rn", "m")
    .replaceAll("vv", "w");
}

// Approximate registrable domain: the last two labels, or three for
// known second-level patterns like co.in / co.uk. Good enough for a
// teaching checker, and labelled as an approximation in the UI.
const SECOND_LEVEL = new Set(["co", "com", "net", "org", "ac", "gov"]);
export function registrableDomain(host) {
  const labels = host.split(".").filter(Boolean);
  if (labels.length <= 2) return host;
  const take =
    labels[labels.length - 1].length === 2 &&
    SECOND_LEVEL.has(labels[labels.length - 2])
      ? 3
      : 2;
  return labels.slice(-take).join(".");
}

function isIpHost(host) {
  return (
    /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || // IPv4
    (host.startsWith("[") && host.includes(":")) || // IPv6 literal
    /^0x[0-9a-f]+$/i.test(host) // hex-encoded IPv4 trick
  );
}

export function checkUrl(input) {
  const raw = typeof input === "string" ? input.trim() : "";
  const signals = [];
  const reasons = [];
  const tips = [];
  const add = (id, label, points, reason) => {
    signals.push({ id, label, points });
    reasons.push(reason);
  };

  if (!raw) {
    return {
      valid: false, empty: true, host: "", domain: "", score: 0,
      band: "empty", signals, reasons,
      tips: ["Paste a link to check it — it is read on this page only, never opened."],
    };
  }

  // Parse safely, offline. A missing scheme is common when copying
  // from a message, so assume https for parsing but flag it.
  const hasScheme = /^[a-z][a-z0-9+.-]*:/i.test(raw);
  let url = null;
  try {
    url = new URL(hasScheme ? raw : `https://${raw}`);
  } catch {
    return {
      valid: false, empty: false, host: "", domain: "", score: 100,
      band: "invalid", signals,
      reasons: ["This does not parse as a valid URL at all — treat anything that garbled as untrustworthy."],
      tips: ["Do not try to open it. If someone sent it claiming to be your bank or a service, contact them through their official app or number instead."],
    };
  }

  const host = url.hostname.toLowerCase();
  const domain = registrableDomain(host);
  const labels = host.split(".").filter(Boolean);
  const subdomainCount = Math.max(0, labels.length - domain.split(".").length);
  const pathAndQuery = `${url.pathname}${url.search}`.toLowerCase();
  const hostLookalike = deLookalike(host);
  const officialBrand = Object.entries(BRAND_DOMAINS).find(([, domains]) =>
    domains.includes(domain),
  )?.[0];

  if (!["http:", "https:"].includes(url.protocol)) {
    add("scheme", "Dangerous scheme", 45,
      `It starts with “${url.protocol}” instead of http/https — links like that can run code or open local files, and no bank or service sends them.`);
  } else if (url.protocol === "http:") {
    add("http", "Not HTTPS", 20,
      "It uses plain http, so anything you type (password, OTP, card number) travels unencrypted — real login and payment pages use https.");
  }
  if (!hasScheme) {
    add("no-scheme", "No scheme", 5,
      "It has no https:// in front, which is how links often arrive in SMS/WhatsApp forwards — the real destination is easier to disguise.");
  }

  if (isIpHost(host)) {
    add("ip-host", "IP-address host", 25,
      `The host is a raw IP address (${host}) instead of a name — real services use their domain; phishers use IPs to skip buying one.`);
  }
  if (url.username || url.password) {
    add("at-trick", "“@” trick", 30,
      "It contains an “@” before the real host: everything before the @ is just a username the browser ignores, so the site you actually reach is the part after it.");
  }
  if (host.includes("xn--")) {
    add("punycode", "Punycode host", 20,
      "The host is punycode (xn--…), which is how lookalike letters from other alphabets are encoded — a favourite way to fake a brand name.");
  } else if (/[^\x00-\x7f]/.test(raw.split("/")[2] ?? "")) {
    add("unicode-host", "Lookalike characters", 20,
      "The host contains non-English lookalike characters that can imitate Latin letters (for example a Cyrillic “а” that is not the letter a).");
  }

  // Brand imitation: brand named in subdomain/path/query, or a
  // lookalike spelling in the domain itself, while the registrable
  // domain is not one of that brand's real domains.
  for (const [brand, domains] of Object.entries(BRAND_DOMAINS)) {
    if (domains.includes(domain)) continue;
    const inHost = hostLookalike.includes(brand);
    const inPath = deLookalike(pathAndQuery).includes(brand);
    if (inHost || inPath) {
      add("brand-lookalike", "Brand lookalike", 30,
        `It name-drops “${brand}” in the ${inHost ? "host" : "path"}, but the real domain is ${domain}, not ${domains[0]} — only the registrable domain decides where you land.`);
      break;
    }
  }

  if (subdomainCount >= 3) {
    add("subdomains", "Excessive subdomains", 15,
      `It stacks ${subdomainCount} subdomains in front of ${domain} — long chains are used to push the real domain off the visible part of the address bar.`);
  } else if (subdomainCount === 2) {
    add("subdomains", "Extra subdomains", 8,
      `It has ${subdomainCount} subdomains in front of ${domain} — check that the part you trust is the registrable domain, not a subdomain.`);
  }

  if (URL_SHORTENERS.has(domain)) {
    add("shortener", "URL shortener", 20,
      `It is a ${domain} short link, so the real destination is hidden until you click — exactly what a phishing message wants.`);
  }
  const tld = labels[labels.length - 1] ?? "";
  if (SUSPICIOUS_TLDS.has(tld)) {
    add("tld", "Suspicious TLD", 15,
      `It ends in .${tld}, a cheap throwaway TLD that appears constantly in phishing kits (a clue, not proof on its own).`);
  }

  // Urgency keywords — skipped on a brand's own domain, where
  // /login and /account are normal.
  if (!officialBrand) {
    const found = URGENCY_KEYWORDS.filter(
      (word) => host.includes(word) || pathAndQuery.includes(word),
    );
    if (found.length) {
      add("keywords", "Urgency keywords", Math.min(24, found.length * 8),
        `It leans on pressure words (${found.slice(0, 4).join(", ")}) — “verify now / account suspended / claim your reward” is the standard phishing script.`);
    }
  }

  const hyphens = (host.match(/-/g) ?? []).length;
  if (hyphens >= 3) {
    add("hyphens", "Many hyphens", 10,
      `The host has ${hyphens} hyphens — real brands rarely need that many; stitched-together names are a phishing tell.`);
  }
  if (url.port) {
    add("port", "Unusual port", 10,
      `It specifies port ${url.port} — normal websites almost never put a port in a link sent to customers.`);
  }
  if (raw.length > 120) {
    add("long", "Very long URL", 20,
      `It is ${raw.length} characters long — extra length is often padding to bury the real domain and parameters.`);
  } else if (raw.length > 75) {
    add("long", "Long URL", 10,
      `It is ${raw.length} characters long — longer than most genuine links, which can hide where it really goes.`);
  }
  const encodings = (raw.match(/%[0-9a-f]{2}/gi) ?? []).length;
  if (/%25[0-9a-f]{2}/i.test(raw)) {
    add("encoding", "Double encoding", 10,
      "It is double-encoded (%25…) — encoding a link twice is a way to slip past simple filters and human eyes.");
  } else if (encodings >= 3) {
    add("encoding", "Heavy encoding", 10,
      `It contains ${encodings} percent-encoded characters — heavy encoding hides readable words from you.`);
  }
  if (/[?&](url|redirect|next|return|target)=https?/i.test(raw)) {
    add("redirect", "Open redirect", 15,
      "It carries a redirect parameter pointing at another address — a trusted-looking first hop that forwards you somewhere else.");
  }
  if (/[?&](otp|password|passwd|pin|cvv|token)=/i.test(raw)) {
    add("secret-param", "Secret in the link", 10,
      "It asks for a secret (OTP/password/PIN/token) right in the link — no genuine service collects those through a URL.");
  }

  const score = Math.min(
    100,
    signals.reduce((total, signal) => total + signal.points, 0),
  );
  const band = riskBand(score);

  if (officialBrand) {
    reasons.unshift(
      `The registrable domain ${domain} really is ${officialBrand}'s own domain — the strongest good sign a link can have (still check who sent it).`,
    );
  } else if (url.protocol === "https:" && score < 10) {
    reasons.unshift(
      "It uses https and shows none of the usual phishing tricks this checker knows.",
    );
  }

  if (score >= 30) {
    tips.push("Do not open it, and never enter a password, OTP, or card detail on a page it leads to.");
    tips.push("Go to the service yourself: open its official app, or type the address you already know — never through this link.");
  } else if (score >= 10) {
    tips.push("Pause before clicking: check who sent it, and reach the service through its official app or a typed address instead.");
  } else {
    tips.push("No obvious tricks spotted — but this checker only reads the link's shape. A clean-looking link from a stranger still deserves suspicion.");
  }
  tips.push("Real banks and services never ask for your OTP, PIN, or full password by link, call, or message.");

  return {
    valid: true, empty: false, host, domain, subdomainCount,
    score, band, signals, reasons, tips: [...new Set(tips)].slice(0, 4),
  };
}
