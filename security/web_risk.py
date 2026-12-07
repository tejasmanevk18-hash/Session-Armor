"""
Website risk heuristics shared (by design) between the backend and the Chrome extension.

The extension runs the same rules locally (extension/lib/analyzer.js) for instant warnings; the backend
re-scores every report itself from the hostname alone and never trusts the client's verdict. Both
implementations are checked against the same test vectors (tests/vectors/web_risk_vectors.json).

Honest scope: these are *heuristics*. They catch obvious look-alike domains, plain-HTTP login pages, raw-IP
sites and similar signals. They cannot judge a site's real reputation, cannot see malicious content, and
cannot prevent session hijacking. A "safe" verdict means "no warning signs found", not "verified safe".

Privacy: input is a hostname, a scheme and a few boolean page signals. Never a path, query string, cookie,
form value or page text.
"""
from __future__ import annotations

import ipaddress
import re

# brand token -> registrable domains that genuinely belong to the brand
BRANDS: dict[str, list[str]] = {
    "paypal": ["paypal.com", "paypal.me", "paypalobjects.com"],
    "google": ["google.com", "google.co.in", "gstatic.com", "googleapis.com", "googleusercontent.com",
               "youtube.com", "gmail.com", "goo.gl"],
    "microsoft": ["microsoft.com", "microsoftonline.com", "live.com", "office.com", "outlook.com", "windows.com",
                  "azure.com", "msn.com", "bing.com"],
    "apple": ["apple.com", "icloud.com", "mzstatic.com"],
    "amazon": ["amazon.com", "amazon.in", "amazon.co.uk", "amazonaws.com", "amazon.de"],
    "facebook": ["facebook.com", "fb.com", "fbcdn.net", "messenger.com"],
    "instagram": ["instagram.com", "cdninstagram.com"],
    "netflix": ["netflix.com", "nflxext.com"],
    "linkedin": ["linkedin.com", "licdn.com"],
    "github": ["github.com", "githubusercontent.com", "github.io"],
    "dropbox": ["dropbox.com", "dropboxusercontent.com"],
    "whatsapp": ["whatsapp.com", "whatsapp.net"],
    "yahoo": ["yahoo.com", "yimg.com"],
    "paytm": ["paytm.com", "paytmbank.com"],
    "hdfcbank": ["hdfcbank.com", "hdfc.com"],
    "icicibank": ["icicibank.com"],
    "onlinesbi": ["onlinesbi.sbi", "sbi.co.in", "onlinesbi.com"],
    "coinbase": ["coinbase.com"],
    "binance": ["binance.com", "binance.us"],
}

MULTI_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "co.in", "net.in", "org.in", "co.jp", "com.br", "com.cn",
    "co.nz", "co.za", "com.sg", "com.mx", "co.kr", "com.tr", "com.hk",
}
SUSPICIOUS_TLDS = {"zip", "mov", "tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "country", "work", "loan",
                   "rest", "icu", "cyou", "monster"}
SENSITIVE_WORDS = ("login", "signin", "verify", "secure", "account", "update", "wallet", "billing", "confirm",
                   "password", "recover", "suspend")

REASON_TEXT: dict[str, str] = {
    "NOT_HTTPS": "The connection is not encrypted (HTTP, not HTTPS).",
    "INSECURE_LOGIN": "A password field is on a page that is not encrypted.",
    "IP_HOST": "The site is a raw IP address instead of a normal domain name.",
    "PUNYCODE": "The domain uses internationalised (xn--) characters, a common look-alike trick.",
    "LOOKALIKE_DOMAIN": "The domain looks like a well-known brand with swapped or doubled characters.",
    "BRAND_TYPO": "The domain is one character away from a well-known brand.",
    "BRAND_IN_SUBDOMAIN": "A well-known brand name appears in front of an unrelated domain.",
    "BRAND_KEYWORD_COMBO": "The domain combines a brand name with words like login, verify or secure.",
    "BRAND_HYPHENATED": "The domain hyphenates a brand name onto other words.",
    "TOO_MANY_SUBDOMAINS": "The address has an unusually long chain of subdomains.",
    "LONG_HOST": "The domain name is unusually long.",
    "MANY_HYPHENS": "The domain contains many hyphens.",
    "SUSPICIOUS_TLD": "The domain ends in an extension often used for throwaway sites.",
    "URL_USERINFO": "The address contains a username section (user@host), often used to disguise the real site.",
    "SENSITIVE_KEYWORD": "The domain contains account-security wording such as login or verify.",
    "SUSPICIOUS_LOGIN_PAGE": "This page asks for a password and the site has other warning signs.",
    "FORM_POSTS_ELSEWHERE": "The login form on this page sends its data to a different website.",
}

SCORES = {
    "NOT_HTTPS": 25, "INSECURE_LOGIN": 35, "IP_HOST": 30, "PUNYCODE": 25, "LOOKALIKE_DOMAIN": 60, "BRAND_TYPO": 45,
    "BRAND_IN_SUBDOMAIN": 55, "BRAND_KEYWORD_COMBO": 55, "BRAND_HYPHENATED": 20, "TOO_MANY_SUBDOMAINS": 10,
    "LONG_HOST": 10, "MANY_HYPHENS": 10, "SUSPICIOUS_TLD": 10, "URL_USERINFO": 25, "SENSITIVE_KEYWORD": 10,
    "SUSPICIOUS_LOGIN_PAGE": 30, "FORM_POSTS_ELSEWHERE": 30,
}

SUSPICIOUS_AT, DANGEROUS_AT = 30, 60
HOST_RE = re.compile(r"^[a-z0-9._:\-]{1,253}$")


def normalize_host(host: str) -> str:
    return (host or "").strip().lower().strip("[]").rstrip(".")


IPV4_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _local_ip(host: str) -> bool:
    """Explicit local ranges (kept identical in extension/lib/analyzer.js): loopback, RFC1918, link-local, ULA."""
    m = IPV4_RE.match(host)
    if m:
        a, b = int(m.group(1)), int(m.group(2))
        return a in (0, 10, 127) or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168) or (a == 169 and b == 254)
    h = host.lower()
    return h == "::1" or h.startswith(("fc", "fd", "fe8", "fe9", "fea", "feb"))


def is_local_host(host: str) -> bool:
    """Loopback, private-range IPs, localhost and single-label intranet names are never scored."""
    if host == "localhost" or host.endswith(".localhost") or host.endswith(".local"):
        return True
    if is_ip(host):
        return _local_ip(host)
    return "." not in host


def registrable_domain(host: str) -> str:
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:]) if len(labels) >= 2 else host


def _name_of(registrable: str) -> str:
    """The brandable part of a registrable domain (the label left of the public suffix)."""
    return registrable.split(".")[0]


def skeleton(text: str) -> str:
    """Collapse common look-alike substitutions so 'paypa1', 'rnicrosoft' and 'g00gle' meet their targets."""
    s = text.lower()
    s = s.replace("rn", "m").replace("vv", "w")
    return s.translate(str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "$": "s", "i": "l"}))


def edit_distance_le_one(a: str, b: str) -> bool:
    if a == b:
        return True
    if abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        return sum(1 for x, y in zip(a, b) if x != y) == 1
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    i = 0
    while i < len(short) and short[i] == long_[i]:
        i += 1
    return short[i:] == long_[i + 1:]


def _is_brand_domain(reg: str, brand: str) -> bool:
    return reg in BRANDS[brand]


def analyze(host: str, scheme: str = "https", signals: dict | None = None) -> dict:
    """Return {'level': safe|suspicious|dangerous, 'score': 0-100, 'reasons': [codes]}."""
    host = normalize_host(host)
    scheme = (scheme or "https").lower()
    sig = signals or {}
    reasons: list[str] = []

    def add(code: str):
        if code not in reasons:
            reasons.append(code)

    local = is_local_host(host)
    if not host or local:
        return {"level": "safe", "score": 0, "reasons": []}

    if scheme == "http":
        add("NOT_HTTPS")
    if sig.get("has_userinfo"):
        add("URL_USERINFO")

    if is_ip(host):
        add("IP_HOST")
    else:
        labels = host.split(".")
        reg = registrable_domain(host)
        name = _name_of(reg)
        sub_labels = labels[: max(0, len(labels) - len(reg.split(".")))]
        if any(label.startswith("xn--") for label in labels):
            add("PUNYCODE")
        if len(labels) > 4:
            add("TOO_MANY_SUBDOMAINS")
        if len(host) > 40:
            add("LONG_HOST")
        if host.replace("xn--", "").count("-") >= 3:
            add("MANY_HYPHENS")
        if labels[-1] in SUSPICIOUS_TLDS:
            add("SUSPICIOUS_TLD")

        for brand in BRANDS:
            if _is_brand_domain(reg, brand):
                continue  # genuinely the brand's own domain
            name_tokens = re.split(r"[-_]", name)
            sensitive_in_name = any(w in name for w in SENSITIVE_WORDS)
            if name != brand and skeleton(name) == skeleton(brand):
                add("LOOKALIKE_DOMAIN")
            elif len(brand) >= 6 and name != brand and edit_distance_le_one(name, brand):
                add("BRAND_TYPO")
            elif any(brand in re.split(r"[-_]", label) for label in sub_labels):
                add("BRAND_IN_SUBDOMAIN")
            elif brand in name_tokens and len(name_tokens) > 1:
                add("BRAND_KEYWORD_COMBO" if sensitive_in_name else "BRAND_HYPHENATED")
            elif brand in name and name != brand and sensitive_in_name:
                add("BRAND_KEYWORD_COMBO")

    if reasons and any(w in host for w in SENSITIVE_WORDS):
        add("SENSITIVE_KEYWORD")

    base = sum(SCORES[r] for r in reasons)
    if sig.get("has_password_field"):
        if scheme == "http":
            add("INSECURE_LOGIN")
        if base >= 20:
            add("SUSPICIOUS_LOGIN_PAGE")
        if sig.get("form_cross_origin"):
            add("FORM_POSTS_ELSEWHERE")

    score = min(100, sum(SCORES[r] for r in reasons))
    level = "dangerous" if score >= DANGEROUS_AT else "suspicious" if score >= SUSPICIOUS_AT else "safe"
    return {"level": level, "score": score, "reasons": reasons}
