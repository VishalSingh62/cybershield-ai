"""Static lexical and structural URL feature extraction for Phishing Detection.

Security guarantee: This module performs purely static string/URI parsing.
It NEVER performs DNS lookups, HTTP requests, or visits submitted URLs.
"""

import math
import re
from collections import Counter
from typing import Dict, List, Tuple
from urllib.parse import urlparse


SUSPICIOUS_KEYWORDS = [
    "login",
    "signin",
    "verify",
    "verification",
    "update",
    "secure",
    "security",
    "account",
    "banking",
    "confirm",
    "password",
    "credential",
    "wallet",
    "paypal",
    "apple",
    "microsoft",
    "amazon",
    "netflix",
    "urgent",
    "suspended",
    "unlock",
    "webscr",
    "billing",
    "invoice",
    "auth",
]

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "cutt.ly",
    "rb.gy",
}

HIGH_RISK_TLDS = {
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "xyz",
    "top",
    "click",
    "zip",
    "work",
    "buzz",
    "icu",
    "monster",
    "rest",
}

URL_FEATURE_COLUMNS: List[str] = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "num_dots",
    "num_hyphens",
    "num_underscores",
    "num_slashes",
    "num_question_marks",
    "num_equals",
    "num_at_symbols",
    "num_ampersands",
    "num_digits",
    "digit_ratio",
    "special_char_count",
    "num_subdomains",
    "has_ip_address",
    "is_https",
    "has_port",
    "suspicious_keyword_count",
    "has_punycode",
    "is_shortener",
    "tld_risk_flag",
    "hostname_entropy",
    "path_entropy",
    "has_double_slash_redirect",
]

IPV4_PATTERN = re.compile(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$")


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(
        -sum((count / length) * math.log2(count / length) for count in counts.values()),
        4,
    )


def extract_url_features(raw_url: str) -> Tuple[Dict[str, float], str]:
    """Extract static lexical/structural features from a URL without visiting it."""
    url = (raw_url or "").strip()
    parse_target = url if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url) else f"http://{url}"
    parsed = urlparse(parse_target)

    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""

    has_ip = 1.0 if IPV4_PATTERN.match(hostname) else 0.0
    is_https = 1.0 if parsed.scheme.lower() == "https" and url.lower().startswith("https://") else 0.0

    # Count subdomains excluding bare apex + TLD
    parts = [p for p in hostname.split(".") if p]
    if has_ip or len(parts) <= 2:
        num_subdomains = 0
    else:
        num_subdomains = len(parts) - 2

    tld = parts[-1] if parts else ""
    tld_risk_flag = 1.0 if tld in HIGH_RISK_TLDS else 0.0
    is_shortener = 1.0 if hostname in SHORTENER_DOMAINS else 0.0
    has_punycode = 1.0 if "xn--" in hostname else 0.0
    has_port = 1.0 if parsed.port is not None else 0.0

    lower_url = url.lower()
    suspicious_keyword_count = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in lower_url)

    num_digits = sum(ch.isdigit() for ch in url)
    url_len = max(len(url), 1)
    special_chars = sum(1 for ch in url if not ch.isalnum() and ch not in {":", "/"})

    # Check for '//' appearing after the scheme
    scheme_idx = url.find("://")
    after_scheme = url[scheme_idx + 3 :] if scheme_idx != -1 else url
    has_double_slash_redirect = 1.0 if "//" in after_scheme else 0.0

    features: Dict[str, float] = {
        "url_length": float(len(url)),
        "hostname_length": float(len(hostname)),
        "path_length": float(len(path)),
        "query_length": float(len(query)),
        "num_dots": float(url.count(".")),
        "num_hyphens": float(url.count("-")),
        "num_underscores": float(url.count("_")),
        "num_slashes": float(url.count("/")),
        "num_question_marks": float(url.count("?")),
        "num_equals": float(url.count("=")),
        "num_at_symbols": float(url.count("@")),
        "num_ampersands": float(url.count("&")),
        "num_digits": float(num_digits),
        "digit_ratio": round(num_digits / url_len, 4),
        "special_char_count": float(special_chars),
        "num_subdomains": float(num_subdomains),
        "has_ip_address": has_ip,
        "is_https": is_https,
        "has_port": has_port,
        "suspicious_keyword_count": float(suspicious_keyword_count),
        "has_punycode": has_punycode,
        "is_shortener": is_shortener,
        "tld_risk_flag": tld_risk_flag,
        "hostname_entropy": _shannon_entropy(hostname),
        "path_entropy": _shannon_entropy(path),
        "has_double_slash_redirect": has_double_slash_redirect,
    }
    return features, hostname or "unknown"
