import math
import re
from urllib.parse import urlparse

# Keywords frequently used in zero-day credential harvesting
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
    if not text: return 0.0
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
    """Parses a raw URL string into 20 numerical lexical features."""
    url = str(url).strip()
    target = url if url.startswith(("http://", "https://")) else "http://" + url

    try:
        url_parsed = urlparse(target)
        hostname = url_parsed.netloc or ""
        path = url_parsed.path or ""
    except ValueError:
        # Fallback for malformed brackets / invalid IPv6 strings in raw datasets
        stripped = re.sub(r"^https?://", "", target, flags=re.IGNORECASE)
        parts = stripped.split("/", 1)
        hostname = parts[0]
        path = "/" + parts[1] if len(parts) > 1 else ""
    
    url_digits = sum(c.isdigit() for c in url)
    host_digits = sum(c.isdigit() for c in hostname)
    subdomains = max(0, hostname.count(".") - 1)

    features = {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "count_dots": url.count("."),
        "count_hyphens": url.count("-"),
        "count_at": url.count("@"),
        "count_qm": url.count("?"),
        "count_and": url.count("&"),
        "count_eq": url.count("="),
        "count_underscore": url.count("_"),
        "count_slash": url.count("/"),
        "count_digits": url_digits,
        "digit_ratio_url": round(url_digits / len(url), 4) if len(url) > 0 else 0.0,
        "digit_ratio_host": round(host_digits / len(hostname), 4) if len(hostname) > 0 else 0.0,
        "count_subdomains": subdomains,
        "has_ip_address": is_ip(hostname),
        "has_suspicious_keyword": int(any(kw in url.lower() for kw in SUSPICIOUS_KEYWORDS)),
        "entropy_url": calculate_entropy(url),
        "entropy_host": calculate_entropy(hostname),
        "is_shortened": 1 if hostname.lower() in {"bit.ly", "tinyurl.com", "goo.gl", "t.co"} else 0
    }
    return features