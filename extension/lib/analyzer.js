/* Session Armor website risk heuristics (browser side).
 * A line-for-line port of security/web_risk.py. Both are verified against tests/vectors/web_risk_vectors.json.
 * Input: hostname, scheme and boolean page signals. Never a path, query string, cookie, form value or page text.
 * These are heuristics: "safe" means "no warning signs found", not "verified safe". */
(function (root) {
  "use strict";
  const BRANDS = {
    paypal: ["paypal.com", "paypal.me", "paypalobjects.com"],
    google: ["google.com", "google.co.in", "gstatic.com", "googleapis.com", "googleusercontent.com", "youtube.com", "gmail.com", "goo.gl"],
    microsoft: ["microsoft.com", "microsoftonline.com", "live.com", "office.com", "outlook.com", "windows.com", "azure.com", "msn.com", "bing.com"],
    apple: ["apple.com", "icloud.com", "mzstatic.com"],
    amazon: ["amazon.com", "amazon.in", "amazon.co.uk", "amazonaws.com", "amazon.de"],
    facebook: ["facebook.com", "fb.com", "fbcdn.net", "messenger.com"],
    instagram: ["instagram.com", "cdninstagram.com"],
    netflix: ["netflix.com", "nflxext.com"],
    linkedin: ["linkedin.com", "licdn.com"],
    github: ["github.com", "githubusercontent.com", "github.io"],
    dropbox: ["dropbox.com", "dropboxusercontent.com"],
    whatsapp: ["whatsapp.com", "whatsapp.net"],
    yahoo: ["yahoo.com", "yimg.com"],
    paytm: ["paytm.com", "paytmbank.com"],
    hdfcbank: ["hdfcbank.com", "hdfc.com"],
    icicibank: ["icicibank.com"],
    onlinesbi: ["onlinesbi.sbi", "sbi.co.in", "onlinesbi.com"],
    coinbase: ["coinbase.com"],
    binance: ["binance.com", "binance.us"],
  };
  const MULTI_PART = new Set(["co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "co.in", "net.in", "org.in", "co.jp", "com.br", "com.cn", "co.nz", "co.za", "com.sg", "com.mx", "co.kr", "com.tr", "com.hk"]);
  const BAD_TLDS = new Set(["zip", "mov", "tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "country", "work", "loan", "rest", "icu", "cyou", "monster"]);
  const SENSITIVE = ["login", "signin", "verify", "secure", "account", "update", "wallet", "billing", "confirm", "password", "recover", "suspend"];
  const REASON_TEXT = {
    NOT_HTTPS: "The connection is not encrypted (HTTP, not HTTPS).",
    INSECURE_LOGIN: "A password field is on a page that is not encrypted.",
    IP_HOST: "The site is a raw IP address instead of a normal domain name.",
    PUNYCODE: "The domain uses internationalised (xn--) characters, a common look-alike trick.",
    LOOKALIKE_DOMAIN: "The domain looks like a well-known brand with swapped or doubled characters.",
    BRAND_TYPO: "The domain is one character away from a well-known brand.",
    BRAND_IN_SUBDOMAIN: "A well-known brand name appears in front of an unrelated domain.",
    BRAND_KEYWORD_COMBO: "The domain combines a brand name with words like login, verify or secure.",
    BRAND_HYPHENATED: "The domain hyphenates a brand name onto other words.",
    TOO_MANY_SUBDOMAINS: "The address has an unusually long chain of subdomains.",
    LONG_HOST: "The domain name is unusually long.",
    MANY_HYPHENS: "The domain contains many hyphens.",
    SUSPICIOUS_TLD: "The domain ends in an extension often used for throwaway sites.",
    URL_USERINFO: "The address contains a username section (user@host), often used to disguise the real site.",
    SENSITIVE_KEYWORD: "The domain contains account-security wording such as login or verify.",
    SUSPICIOUS_LOGIN_PAGE: "This page asks for a password and the site has other warning signs.",
    FORM_POSTS_ELSEWHERE: "The login form on this page sends its data to a different website.",
  };
  const SCORES = { NOT_HTTPS: 25, INSECURE_LOGIN: 35, IP_HOST: 30, PUNYCODE: 25, LOOKALIKE_DOMAIN: 60, BRAND_TYPO: 45, BRAND_IN_SUBDOMAIN: 55, BRAND_KEYWORD_COMBO: 55,
    BRAND_HYPHENATED: 20, TOO_MANY_SUBDOMAINS: 10, LONG_HOST: 10, MANY_HYPHENS: 10, SUSPICIOUS_TLD: 10, URL_USERINFO: 25, SENSITIVE_KEYWORD: 10,
    SUSPICIOUS_LOGIN_PAGE: 30, FORM_POSTS_ELSEWHERE: 30 };
  const SUSPICIOUS_AT = 30, DANGEROUS_AT = 60;
  const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

  const normalizeHost = (h) => String(h || "").trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  function isIPv4(h) { const m = IPV4.exec(h); return !!m && m.slice(1).every((x) => Number(x) <= 255); }
  const isIPv6 = (h) => h.includes(":") && /^[0-9a-f:.]+$/.test(h);
  const isIp = (h) => isIPv4(h) || isIPv6(h);
  function localIp(h) {
    const m = IPV4.exec(h);
    if (m) { const a = +m[1], b = +m[2]; return a === 0 || a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254); }
    return h === "::1" || /^(fc|fd|fe8|fe9|fea|feb)/.test(h);
  }
  function isLocalHost(h) {
    if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local")) return true;
    if (isIp(h)) return localIp(h);
    return !h.includes(".");
  }
  function registrableDomain(host) {
    const l = host.split(".");
    if (l.length >= 3 && MULTI_PART.has(l.slice(-2).join("."))) return l.slice(-3).join(".");
    return l.length >= 2 ? l.slice(-2).join(".") : host;
  }
  function skeleton(t) {
    return t.toLowerCase().split("rn").join("m").split("vv").join("w")
      .replace(/[01345$i]/g, (c) => ({ "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "$": "s", i: "l" }[c]));
  }
  function editLeOne(a, b) {
    if (a === b) return true;
    if (Math.abs(a.length - b.length) > 1) return false;
    if (a.length === b.length) { let d = 0; for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) d++; return d === 1; }
    const [s, l] = a.length < b.length ? [a, b] : [b, a];
    let i = 0; while (i < s.length && s[i] === l[i]) i++;
    return s.slice(i) === l.slice(i + 1);
  }

  function analyze(host, scheme, signals) {
    host = normalizeHost(host); scheme = String(scheme || "https").toLowerCase();
    const sig = signals || {}, reasons = [];
    const add = (c) => { if (!reasons.includes(c)) reasons.push(c); };
    if (!host || isLocalHost(host)) return { level: "safe", score: 0, reasons: [] };
    if (scheme === "http") add("NOT_HTTPS");
    if (sig.has_userinfo) add("URL_USERINFO");
    if (isIp(host)) add("IP_HOST");
    else {
      const labels = host.split("."), reg = registrableDomain(host), name = reg.split(".")[0];
      const subLabels = labels.slice(0, Math.max(0, labels.length - reg.split(".").length));
      if (labels.some((l) => l.startsWith("xn--"))) add("PUNYCODE");
      if (labels.length > 4) add("TOO_MANY_SUBDOMAINS");
      if (host.length > 40) add("LONG_HOST");
      if ((host.split("xn--").join("").match(/-/g) || []).length >= 3) add("MANY_HYPHENS");
      if (BAD_TLDS.has(labels[labels.length - 1])) add("SUSPICIOUS_TLD");
      for (const brand of Object.keys(BRANDS)) {
        if (BRANDS[brand].includes(reg)) continue;
        const nameTokens = name.split(/[-_]/), sensitiveInName = SENSITIVE.some((w) => name.includes(w));
        if (name !== brand && skeleton(name) === skeleton(brand)) add("LOOKALIKE_DOMAIN");
        else if (brand.length >= 6 && name !== brand && editLeOne(name, brand)) add("BRAND_TYPO");
        else if (subLabels.some((l) => l.split(/[-_]/).includes(brand))) add("BRAND_IN_SUBDOMAIN");
        else if (nameTokens.includes(brand) && nameTokens.length > 1) add(sensitiveInName ? "BRAND_KEYWORD_COMBO" : "BRAND_HYPHENATED");
        else if (name.includes(brand) && name !== brand && sensitiveInName) add("BRAND_KEYWORD_COMBO");
      }
    }
    if (reasons.length && SENSITIVE.some((w) => host.includes(w))) add("SENSITIVE_KEYWORD");
    const base = reasons.reduce((n, r) => n + SCORES[r], 0);
    if (sig.has_password_field) {
      if (scheme === "http") add("INSECURE_LOGIN");
      if (base >= 20) add("SUSPICIOUS_LOGIN_PAGE");
      if (sig.form_cross_origin) add("FORM_POSTS_ELSEWHERE");
    }
    const score = Math.min(100, reasons.reduce((n, r) => n + SCORES[r], 0));
    return { level: score >= DANGEROUS_AT ? "dangerous" : score >= SUSPICIOUS_AT ? "suspicious" : "safe", score, reasons };
  }

  const api = { analyze, registrableDomain, normalizeHost, isLocalHost, REASON_TEXT };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  root.SAAnalyzer = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
