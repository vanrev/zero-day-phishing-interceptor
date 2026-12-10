import math
import re
from urllib.parse import urlparse

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "update", "secure", "banking", "account",
    "signin", "confirm", "security", "ebayisapi", "webscr", "password"
]

FEATURE_NAMES = [
    "url_length", "hostname_length", "path_length", "count_dots",
    "count_hyphens", "count_at", "count_qm", "count_and", "count_eq",
    "count_underscore", "count_slash", "count_digits", "digit_ratio_url",
    "digit_ratio_host", "count_subdomains", "has_ip_address",
    "has_suspicious_keyword", "entropy_url", "entropy_host", "is_shortened"
]

def calculate_entropy(text: str) -> float:
    """Calculates Shannon entropy to detect algorithmically generated domains."""
    if not text:
        return 0.0
    entropy = 0.0
    char_counts = {char: text.count(char) for char in set(text)}
    for count in char_counts.values():
        prob = count / len(text)
        entropy -= prob * math.log2(prob)
    return round(entropy, 4)

def is_ip(hostname: str) -> int:
    ip_pattern = r"^(?:\d{1,3}\.){3}\d{1,3}$"
    return 1 if re.match(ip_pattern, hostname) else 0

def extract_features(url: str) -> dict:
    """Normalizes scheme while preserving root '/' to match training data."""
    raw_url = str(url).strip()
    target = raw_url if raw_url.startswith(("http://", "https://")) else "http://" + raw_url

    # Strip scheme only; keep or append '/' so bare homepages match training data
    clean_url = re.sub(r"^https?://", "", raw_url, flags=re.IGNORECASE)
    if "/" not in clean_url:
        clean_url += "/"

    try:
        url_parsed = urlparse(target)
        hostname = (url_parsed.netloc or "").split(":")[0].lower()
        path = url_parsed.path or "/"
    except ValueError:
        parts = clean_url.split("/", 1)
        hostname = parts[0].split(":")[0].lower()
        path = "/" + parts[1] if len(parts) > 1 else "/"

    url_digits = sum(c.isdigit() for c in clean_url)
    host_digits = sum(c.isdigit() for c in hostname)
    subdomains = max(0, hostname.count(".") - 1)

    return {
        "url_length": len(clean_url),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "count_dots": clean_url.count("."),
        "count_hyphens": clean_url.count("-"),
        "count_at": clean_url.count("@"),
        "count_qm": clean_url.count("?"),
        "count_and": clean_url.count("&"),
        "count_eq": clean_url.count("="),
        "count_underscore": clean_url.count("_"),
        "count_slash": clean_url.count("/"),
        "count_digits": url_digits,
        "digit_ratio_url": round(url_digits / len(clean_url), 4) if clean_url else 0.0,
        "digit_ratio_host": round(host_digits / len(hostname), 4) if hostname else 0.0,
        "count_subdomains": subdomains,
        "has_ip_address": is_ip(hostname),
        "has_suspicious_keyword": int(any(kw in clean_url.lower() for kw in SUSPICIOUS_KEYWORDS)),
        "entropy_url": calculate_entropy(clean_url),
        "entropy_host": calculate_entropy(hostname),
        "is_shortened": 1 if hostname in {"bit.ly", "tinyurl.com", "goo.gl", "t.co"} else 0
    }