import json
import math
import re
import unicodedata
from pathlib import Path
from urllib.parse import unquote, urlparse

import numpy as np
import tldextract
from pyfusefilter import Fuse16
from rapidfuzz.distance import JaroWinkler, Levenshtein

ASSETS_DIR = Path(__file__).parent / "assets"

# Offline PSL parser (zero network requests)
OFFLINE_TLD = tldextract.TLDExtract(suffix_list_urls=())

SUSPICIOUS_KEYWORDS = {
    "login", "verify", "update", "secure", "banking", "account",
    "signin", "confirm", "security", "ebayisapi", "webscr", "password",
    "wallet", "recover", "suspend", "validate", "oauth", "billing",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd",
    "cutt.ly", "rb.gy", "shorturl.at", "rebrand.ly", "tiny.cc",
}

FREE_HOSTING_SUFFIXES = {
    "pages.dev", "web.app", "vercel.app", "netlify.app", "workers.dev",
    "github.io", "firebaseapp.com", "herokuapp.com", "blogspot.com",
    "wixsite.com", "weebly.com", "000webhostapp.com", "azurewebsites.net",
    "nip.io", "sslip.io", "onrender.com", "duckdns.org", "ngrok.io",
}

INVISIBLE_CODEPOINTS = {"\u200b", "\u200c", "\u200d", "\u200e", "\u200f", "\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\ufeff"}

IP_REGEX = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
PCT_ENC_REGEX = re.compile(r"%[0-9a-fA-F]{2}")

# Lazy-loaded offline assets
_CONFUSABLES: dict[str, str] = {}
_TRANCO_1M: Fuse16 | None = None
_TRANCO_100K: Fuse16 | None = None
_TOP5K_ALLOWLIST: set[str] = set()
_TOP_BRANDS: list[str] = []


def _load_assets():
    global _CONFUSABLES, _TRANCO_1M, _TRANCO_100K, _TOP5K_ALLOWLIST, _TOP_BRANDS
    if _CONFUSABLES:
        return
    conf_path = ASSETS_DIR / "confusables_map.json"
    if conf_path.exists():
        _CONFUSABLES = json.loads(conf_path.read_text(encoding="utf-8"))
    f1m_path = ASSETS_DIR / "tranco_1m.fuse16"
    if f1m_path.exists():
        _TRANCO_1M = Fuse16.deserialize(f1m_path.read_bytes())
    f100k_path = ASSETS_DIR / "tranco_100k.fuse16"
    if f100k_path.exists():
        _TRANCO_100K = Fuse16.deserialize(f100k_path.read_bytes())
    allow_path = ASSETS_DIR / "top5k_allowlist.json"
    if allow_path.exists():
        _TOP5K_ALLOWLIST = set(json.loads(allow_path.read_text(encoding="utf-8")))
    brands_path = ASSETS_DIR / "top_brands.json"
    if brands_path.exists():
        _TOP_BRANDS = json.loads(brands_path.read_text(encoding="utf-8"))


def calculate_entropy(text: str) -> float:
    if not text:
        return 0.0
    length = len(text)
    counts = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    ent = -sum((c / length) * math.log2(c / length) for c in counts.values())
    return round(ent, 4)


def decode_punycode_host(hostname: str) -> tuple[str, int]:
    labels = hostname.split(".")
    has_puny = 0
    decoded = []
    for lbl in labels:
        if lbl.startswith("xn--"):
            has_puny = 1
            try:
                decoded.append(lbl.encode("ascii").decode("idna"))
            except Exception:
                decoded.append(lbl)
        else:
            decoded.append(lbl)
    return ".".join(decoded), has_puny


def uts39_skeleton_and_scripts(text: str) -> tuple[str, int, int]:
    """Computes UTS #39 visual skeleton, confusable char count, and mixed-script risk level."""
    _load_assets()
    nfd = unicodedata.normalize("NFD", text)
    skeleton_chars = []
    confusable_count = 0
    scripts = set()

    for ch in nfd:
        if ch in _CONFUSABLES:
            mapped = _CONFUSABLES[ch]
            if not ch.isascii():
                confusable_count += 1
            skeleton_chars.append(mapped)
        else:
            skeleton_chars.append(ch)

        if ch.isalpha():
            name = unicodedata.name(ch, "")
            script = name.split()[0] if name else "UNKNOWN"
            scripts.add(script)

    skeleton = unicodedata.normalize("NFD", "".join(skeleton_chars)).lower()
    if len(scripts) <= 1:
        script_level = 0  # Single script
    elif scripts <= {"LATIN", "COMMON", "HIRAGANA", "KATAKANA", "CJK", "HANGUL"} and "HIRAGANA" not in scripts:
        script_level = 1  # Moderately restrictive
    else:
        script_level = 2  # Mixed high-risk (e.g., Latin+Cyrillic, Latin+Greek, or Hiragana lookalike)
    return skeleton, confusable_count, script_level


def recursive_unquote(text: str, max_depth: int = 3) -> str:
    curr = text
    for _ in range(max_depth):
        nxt = unquote(curr)
        if nxt == curr:
            break
        curr = nxt
    return curr


def is_trusted_top5k(url: str) -> bool:
    """Strict curated Top-5,000 exact root allowlist (excludes shared hosting/shorteners)."""
    _load_assets()
    raw = str(url).strip()
    target = raw if re.match(r"^https?://", raw, re.IGNORECASE) else "http://" + raw
    host = (urlparse(target).hostname or "").lower().rstrip(".")
    if not host or host in URL_SHORTENERS:
        return False
    ext = OFFLINE_TLD(host)
    etld1 = ext.top_domain_under_public_suffix
    return bool(
        etld1
        and etld1 in _TOP5K_ALLOWLIST
        and ext.suffix not in FREE_HOSTING_SUFFIXES
        and etld1 not in FREE_HOSTING_SUFFIXES
    )


CATEGORICAL_FEATURES = ["tld", "public_suffix"]

NUMERIC_FEATURES = [
    # 20 core lexical features
    "url_length", "hostname_length", "path_length", "count_dots", "count_hyphens",
    "count_at", "count_qm", "count_and", "count_eq", "count_underscore",
    "count_slash", "count_digits", "digit_ratio_url", "digit_ratio_host",
    "count_subdomains", "has_ip_address", "has_suspicious_keyword",
    "entropy_url", "entropy_host", "is_shortened",
    # 4 Punycode & UTS #39 homograph features
    "has_punycode_label", "uts39_mixed_script_level",
    "confusable_char_count", "skeleton_diff_ratio",
    # 5 brand similarity & Tranco membership features
    "in_tranco_100k", "in_tranco_1m", "brand_in_subdomain_not_etld",
    "max_brand_jw_sim_etld", "etld_is_exact_brand_match",
    # 1 free-hosting flag (+ 2 categorical TLD/suffix features above = 3)
    "is_free_hosting_subdomain",
    # 6 adversarial perturbation hardening features
    "percent_encoded_chars", "double_encoded_flag", "invisible_unicode_flag",
    "path_token_entropy_std", "avg_to_max_token_len_ratio",
    "subdomain_has_suspicious_token",
]

FEATURE_NAMES = NUMERIC_FEATURES + CATEGORICAL_FEATURES  # 36 numeric + 2 categorical = 38 total


def extract_features(url: str) -> dict:
    _load_assets()
    raw_url = str(url).strip()
    target = raw_url if re.match(r"^https?://", raw_url, re.IGNORECASE) else "http://" + raw_url

    # Measure encoding/obfuscation flags BEFORE recursive decoding
    percent_encoded_chars = len(PCT_ENC_REGEX.findall(raw_url))
    double_encoded_flag = int("%25" in raw_url.lower())
    invisible_unicode_flag = int(any(ch in INVISIBLE_CODEPOINTS for ch in raw_url))

    parsed = urlparse(target)
    hostname = (parsed.hostname or "").lower().rstrip(".")
    if hostname.startswith("www."):
        hostname = hostname[4:]

    path_raw = parsed.path or "/"
    query_raw = parsed.query or ""

    # Recursively decode path & query to neutralize %6c%6f%67%69%6e evasion
    decoded_path = recursive_unquote(path_raw)
    decoded_query = recursive_unquote(query_raw)
    clean_url = f"{hostname}{decoded_path}" + (f"?{decoded_query}" if decoded_query else "")

    # PSL decomposition
    ext = OFFLINE_TLD(hostname)
    tld = (ext.suffix.split(".")[-1] if ext.suffix else "unknown").lower() or "unknown"
    public_suffix = (ext.suffix or "unknown").lower()
    domain_label = (ext.domain or "").lower()
    subdomain = (ext.subdomain or "").lower()
    etld1 = (ext.top_domain_under_public_suffix or hostname).lower()

    # Punycode & UTS #39 confusables
    decoded_host, has_punycode_label = decode_punycode_host(hostname)
    host_skeleton, confusable_char_count, script_level = uts39_skeleton_and_scripts(decoded_host)
    skeleton_diff_ratio = round(
        Levenshtein.normalized_distance(decoded_host.lower(), host_skeleton), 4
    ) if decoded_host else 0.0

    # Brand similarity on UTS #39 skeleton of the registered domain label
    dom_skel, _, _ = uts39_skeleton_and_scripts(decode_punycode_host(domain_label)[0])
    sub_skel, _, _ = uts39_skeleton_and_scripts(decode_punycode_host(subdomain)[0])
    max_brand_jw = 0.0
    exact_brand_match = 0
    brand_in_sub = 0
    for b in _TOP_BRANDS:
        if dom_skel == b:
            exact_brand_match = 1
            max_brand_jw = 1.0
        else:
            sim = JaroWinkler.normalized_similarity(dom_skel, b, score_cutoff=0.70)
            if sim > max_brand_jw:
                max_brand_jw = sim
        if b in sub_skel and dom_skel != b:
            brand_in_sub = 1

    # Tranco Top-1M / 100K Binary Fuse Filter checks
    in_tranco_1m = int(etld1 in _TRANCO_1M) if _TRANCO_1M is not None else 0
    in_tranco_100k = int(etld1 in _TRANCO_100K) if _TRANCO_100K is not None else 0

    # Free hosting / commercial subdomain check
    is_free_hosting = int(
        public_suffix in FREE_HOSTING_SUFFIXES or etld1 in FREE_HOSTING_SUFFIXES
    )

    # Token-padding & order-invariant subdomain checks
    path_tokens = [t for t in re.split(r"[/\-_.?&=]+", decoded_path + " " + decoded_query) if t]
    if len(path_tokens) >= 2:
        token_entropies = [calculate_entropy(t) for t in path_tokens]
        path_token_entropy_std = round(float(np.std(token_entropies)), 4)
        token_lens = [len(t) for t in path_tokens]
        avg_to_max_token_len_ratio = round(float(np.mean(token_lens) / max(token_lens)), 4)
    else:
        path_token_entropy_std = 0.0
        avg_to_max_token_len_ratio = 1.0

    sub_tokens = set(t for t in re.split(r"[.\-_]+", sub_skel) if t)
    subdomain_has_suspicious_token = int(bool(sub_tokens.intersection(SUSPICIOUS_KEYWORDS)))

    url_digits = sum(c.isdigit() for c in clean_url)
    host_digits = sum(c.isdigit() for c in hostname)
    url_len = max(len(clean_url), 1)
    host_len = max(len(hostname), 1)
    sub_count = len([s for s in subdomain.split(".") if s]) if subdomain else 0

    return {
        # 20 core lexical
        "url_length": len(clean_url),
        "hostname_length": len(hostname),
        "path_length": len(decoded_path),
        "count_dots": clean_url.count("."),
        "count_hyphens": clean_url.count("-"),
        "count_at": raw_url.count("@"),
        "count_qm": clean_url.count("?"),
        "count_and": clean_url.count("&"),
        "count_eq": clean_url.count("="),
        "count_underscore": clean_url.count("_"),
        "count_slash": clean_url.count("/"),
        "count_digits": url_digits,
        "digit_ratio_url": round(url_digits / url_len, 4),
        "digit_ratio_host": round(host_digits / host_len, 4),
        "count_subdomains": sub_count,
        "has_ip_address": int(bool(IP_REGEX.match(hostname))),
        "has_suspicious_keyword": int(any(kw in clean_url.lower() for kw in SUSPICIOUS_KEYWORDS)),
        "entropy_url": calculate_entropy(clean_url),
        "entropy_host": calculate_entropy(hostname),
        "is_shortened": int(hostname in URL_SHORTENERS or etld1 in URL_SHORTENERS),
        # 4 homograph
        "has_punycode_label": has_punycode_label,
        "uts39_mixed_script_level": script_level,
        "confusable_char_count": confusable_char_count,
        "skeleton_diff_ratio": skeleton_diff_ratio,
        # 5 brand & Tranco
        "in_tranco_100k": in_tranco_100k,
        "in_tranco_1m": in_tranco_1m,
        "brand_in_subdomain_not_etld": brand_in_sub,
        "max_brand_jw_sim_etld": round(float(max_brand_jw), 4),
        "etld_is_exact_brand_match": exact_brand_match,
        # 3 TLD & hosting
        "is_free_hosting_subdomain": is_free_hosting,
        "tld": tld,
        "public_suffix": public_suffix,
        # 6 adversarial hardening
        "percent_encoded_chars": percent_encoded_chars,
        "double_encoded_flag": double_encoded_flag,
        "invisible_unicode_flag": invisible_unicode_flag,
        "path_token_entropy_std": path_token_entropy_std,
        "avg_to_max_token_len_ratio": avg_to_max_token_len_ratio,
        "subdomain_has_suspicious_token": subdomain_has_suspicious_token,
    }


def locate_suspicious_spans(url: str) -> list[dict]:
    """Deterministic character-index span locator for UI highlighting (zero ML latency)."""
    _load_assets()
    spans = []
    lower = url.lower()

    for m in re.finditer(r"xn--[a-z0-9-]+", lower):
        spans.append({"start": m.start(), "end": m.end(), "tag": "Punycode/IDN", "severity": "high"})
    for m in re.finditer(r"%25[0-9a-f]{2}", lower):
        spans.append({"start": m.start(), "end": m.end(), "tag": "Double-encoding", "severity": "high"})
    for m in re.finditer(r"@", url):
        spans.append({"start": m.start(), "end": m.end(), "tag": "Userinfo @ trick", "severity": "high"})

    parsed = urlparse(url if re.match(r"^https?://", url, re.IGNORECASE) else "http://" + url)
    host = (parsed.hostname or "").lower()
    ext = OFFLINE_TLD(host)
    if ext.subdomain:
        for b in _TOP_BRANDS:
            if b in ext.subdomain.lower() and b != (ext.domain or "").lower():
                idx = lower.find(b)
                if idx != -1:
                    spans.append({"start": idx, "end": idx + len(b), "tag": f"Spoofed brand '{b}' in subdomain", "severity": "high"})
                break
    for kw in SUSPICIOUS_KEYWORDS:
        idx = lower.find(kw)
        if idx != -1:
            spans.append({"start": idx, "end": idx + len(kw), "tag": f"Credential keyword '{kw}'", "severity": "medium"})
            if len(spans) >= 5:
                break
    return spans