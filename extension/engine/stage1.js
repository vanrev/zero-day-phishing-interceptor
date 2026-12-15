const SUSPICIOUS_KEYWORDS = new Set([
  "login", "verify", "update", "secure", "banking", "account",
  "signin", "confirm", "security", "ebayisapi", "webscr", "password",
  "wallet", "recover", "suspend", "validate", "oauth", "billing"
]);

const URL_SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd",
  "cutt.ly", "rb.gy", "shorturl.at", "rebrand.ly", "tiny.cc"
]);

const FREE_HOSTING_SUFFIXES = new Set([
  "pages.dev", "web.app", "vercel.app", "netlify.app", "workers.dev",
  "github.io", "firebaseapp.com", "herokuapp.com", "blogspot.com",
  "wixsite.com", "weebly.com", "000webhostapp.com", "azurewebsites.net",
  "nip.io", "sslip.io", "onrender.com", "duckdns.org", "ngrok.io"
]);

const MULTI_PART_SUFFIXES = new Set([
  "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
  "co.in", "net.in", "org.in", "gov.in", "ac.in", "co.jp", "ne.jp",
  "or.jp", "com.br", "com.mx", "com.cn", "com.tw", "com.hk", "com.sg",
  "co.za", "co.nz", "co.kr", "com.tr", "com.ar", "com.co", "com.my",
  ...FREE_HOSTING_SUFFIXES
]);

const INVISIBLE_RE = /[\u200b-\u200f\u202a-\u202e\ufeff]/;
const IP_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const PCT_RE = /%[0-9a-fA-F]{2}/g;

const REASON_TRANSLATIONS = {
  has_punycode_label: "Uses Punycode (xn--) encoding often abused in lookalike domain spoofing",
  uts39_mixed_script_level: "Mixes characters from different alphabets to mimic a trusted site",
  confusable_char_count: "Contains visually deceptive homoglyph characters",
  skeleton_diff_ratio: "Hostname contains lookalike characters differing from standard Latin text",
  brand_in_subdomain_not_etld: "Places a well-known brand name in a subdomain to disguise the real host",
  max_brand_jw_sim_etld: "Domain name closely resembles a frequently impersonated brand (typosquatting)",
  is_free_hosting_subdomain: "Hosted on a free cloud-subdomain platform commonly abused for phishing",
  tld_te: "Uses a top-level domain (TLD) with elevated phishing abuse rates",
  public_suffix_te: "Uses a public suffix frequently associated with phishing campaigns",
  double_encoded_flag: "Uses double percent-encoding (%25) to conceal suspicious URL text",
  percent_encoded_chars: "Contains heavy percent-encoding obfuscating the web address",
  invisible_unicode_flag: "Contains hidden zero-width or directional Unicode characters",
  has_ip_address: "Uses a raw IP address instead of a registered domain name",
  is_shortened: "Uses a URL shortening service that hides the true destination",
  has_suspicious_keyword: "Contains credential-harvesting keywords (e.g., login, verify, banking)",
  subdomain_has_suspicious_token: "Embeds sensitive account keywords inside the subdomain structure",
  count_at: "Contains an '@' symbol that obscures the real destination server",
  entropy_url: "Exhibits unusually high URL character randomness typical of generated links",
  entropy_host: "Hostname shows irregular character randomness typical of throwaway domains",
  in_tranco_1m: "Domain does not appear in the Tranco Top-1M established site ranking",
  in_tranco_100k: "Domain is outside the Tranco Top-100K high-trust websites",
  url_length: "Unusually long URL structure commonly used to hide malicious paths",
  hostname_length: "Abnormal hostname length often used in spoofed domains",
  path_length: "Unusually long path structure frequently used by phishing kits",
  count_dots: "Excessive dots in the URL used to mimic multi-level trusted domains",
  count_hyphens: "Suspicious hyphen pattern commonly seen in spoofed brand domains",
  count_slash: "Deeply nested URL directory path typical of credential-harvesting kits",
  digit_ratio_url: "High proportion of digits in the URL typical of auto-generated links",
  digit_ratio_host: "High proportion of digits in the hostname typical of throwaway domains",
  count_subdomains: "Excessive subdomain nesting used to obscure the true registered domain"
};

const MIN_EXPLAIN = {
  has_punycode_label: 1, uts39_mixed_script_level: 1, confusable_char_count: 1,
  brand_in_subdomain_not_etld: 1, max_brand_jw_sim_etld: 0.80, is_free_hosting_subdomain: 1,
  double_encoded_flag: 1, percent_encoded_chars: 2, invisible_unicode_flag: 1,
  has_ip_address: 1, is_shortened: 1, has_suspicious_keyword: 1,
  subdomain_has_suspicious_token: 1, count_at: 1, entropy_url: 4.2,
  entropy_host: 3.5, url_length: 55, hostname_length: 24, path_length: 25,
  count_slash: 4, count_dots: 3, count_hyphens: 2, count_subdomains: 2,
  digit_ratio_url: 0.15, digit_ratio_host: 0.20
};

let _loaded = null;

export async function loadStage1Assets() {
  if (_loaded) return _loaded;
  const loadJson = (p) => fetch(chrome.runtime.getURL(p)).then((r) => r.json());
  const loadBin = (p) => fetch(chrome.runtime.getURL(p)).then((r) => r.arrayBuffer()).then((b) => new Uint8Array(b));

  const [bundle, allowArr, brands, confusables, bloomMeta, bloom1m, bloom100k] = await Promise.all([
    loadJson("models/stage1_bundle.json"),
    loadJson("models/top5k_allowlist.json"),
    loadJson("models/top_brands.json"),
    loadJson("models/confusables_map.json"),
    loadJson("models/bloom_meta.json"),
    loadBin("models/tranco_1m.bloom"),
    loadBin("models/tranco_100k.bloom")
  ]);

  _loaded = {
    bundle,
    allowlist: new Set(allowArr),
    brands,
    confusables,
    bloomMeta,
    bloom1m,
    bloom100k
  };
  return _loaded;
}

function fnv1a32(str, seed) {
  let h = seed >>> 0;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  return h >>> 0;
}

function bloomHas(buf, m, k, str) {
  const h1 = fnv1a32(str, 2166136261);
  const h2 = (fnv1a32(str, 3735928559) | 1) >>> 0;
  for (let i = 0; i < k; i++) {
    const bit = (h1 + Math.imul(i, h2)) % m;
    if ((buf[bit >>> 3] & (1 << (bit & 7))) === 0) return 0;
  }
  return 1;
}

function parsePSL(hostname) {
  if (!hostname || IP_RE.test(hostname)) {
    return { tld: "unknown", suffix: "unknown", domain: "", subdomain: "", etld1: hostname };
  }
  const parts = hostname.split(".").filter(Boolean);
  if (parts.length < 2) {
    return { tld: "unknown", suffix: "unknown", domain: hostname, subdomain: "", etld1: hostname };
  }
  const last2 = parts.slice(-2).join(".");
  const suffix = MULTI_PART_SUFFIXES.has(last2) && parts.length >= 3 ? last2 : parts[parts.length - 1];
  const suffixLen = suffix.split(".").length;
  const domain = parts[parts.length - suffixLen - 1] || "";
  const subdomain = parts.slice(0, parts.length - suffixLen - 1).join(".");
  const tld = suffix.split(".").pop() || "unknown";
  const etld1 = domain ? `${domain}.${suffix}` : hostname;
  return { tld, suffix, domain, subdomain, etld1 };
}

function entropy(s) {
  if (!s) return 0;
  const counts = {};
  for (let i = 0; i < s.length; i++) counts[s[i]] = (counts[s[i]] || 0) + 1;
  let ent = 0;
  const len = s.length;
  for (const k in counts) {
    const p = counts[k] / len;
    ent -= p * Math.log2(p);
  }
  return Math.round(ent * 10000) / 10000;
}

function recursiveDecode(s) {
  let curr = s;
  for (let i = 0; i < 3; i++) {
    try {
      const nxt = decodeURIComponent(curr);
      if (nxt === curr) break;
      curr = nxt;
    } catch {
      break;
    }
  }
  return curr;
}

function jaroWinkler(a, b) {
  if (!a || !b) return 0;
  if (a === b) return 1;
  const maxDist = Math.floor(Math.max(a.length, b.length) / 2) - 1;
  const aMatch = new Uint8Array(a.length);
  const bMatch = new Uint8Array(b.length);
  let matches = 0;
  for (let i = 0; i < a.length; i++) {
    const start = Math.max(0, i - maxDist);
    const end = Math.min(i + maxDist + 1, b.length);
    for (let j = start; j < end; j++) {
      if (!bMatch[j] && a[i] === b[j]) {
        aMatch[i] = bMatch[j] = 1;
        matches++;
        break;
      }
    }
  }
  if (!matches) return 0;
  let t = 0, k = 0;
  for (let i = 0; i < a.length; i++) {
    if (aMatch[i]) {
      while (!bMatch[k]) k++;
      if (a[i] !== b[k]) t++;
      k++;
    }
  }
  const jaro = (matches / a.length + matches / b.length + (matches - t / 2) / matches) / 3;
  let prefix = 0;
  for (let i = 0; i < Math.min(4, a.length, b.length) && a[i] === b[i]; i++) prefix++;
  return jaro + prefix * 0.1 * (1 - jaro);
}

function evalLgbTree(node, x) {
  let curr = node;
  while (curr.length > 1) {
    curr = x[curr[0]] <= curr[1] ? curr[2] : curr[3];
  }
  return curr[0];
}

function evalEbm(ebm, feats) {
  let raw = ebm.intercept;
  const contribs = [];
  for (let i = 0; i < ebm.term_names.length; i++) {
    const name = ebm.term_names[i];
    const val = feats[name] ?? 0;
    const bins = ebm.bins[i];
    let lo = 0, hi = bins.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (bins[mid] <= val) lo = mid + 1;
      else hi = mid;
    }
    const score = ebm.scores[i][lo + 1] ?? 0;
    raw += score;
    contribs.push([name, score]);
  }
  return { prob: 1 / (1 + Math.exp(-Math.max(-30, Math.min(30, raw)))), contribs };
}

export function interpGate(gate, inputs) {
  let z = gate.intercept;
  for (let i = 0; i < gate.coef.length; i++) z += gate.coef[i] * inputs[i];
  const xs = gate.iso_x, ys = gate.iso_y;
  let prob;
  if (z <= xs[0]) prob = ys[0];
  else if (z >= xs[xs.length - 1]) prob = ys[ys.length - 1];
  else {
    let lo = 0, hi = xs.length - 1;
    while (lo + 1 < hi) {
      const mid = (lo + hi) >>> 1;
      if (xs[mid] <= z) lo = mid;
      else hi = mid;
    }
    const t = (z - xs[lo]) / Math.max(xs[lo + 1] - xs[lo], 1e-12);
    prob = ys[lo] + t * (ys[lo + 1] - ys[lo]);
  }
  prob = Math.max(0, Math.min(1, prob));
  const in0 = prob <= gate.q0;
  const in1 = 1 - prob <= gate.q1;
  const verdict = in0 && !in1 ? "safe" : in1 && !in0 ? "phishing" : "suspicious";
  return { prob, verdict };
}

function locateSpans(url, brands, psl) {
  const spans = [];
  const lower = url.toLowerCase();
  for (const m of lower.matchAll(/xn--[a-z0-9-]+/g)) {
    spans.push({ start: m.index, end: m.index + m[0].length, tag: "Punycode/IDN", severity: "high" });
  }
  for (const m of lower.matchAll(/%25[0-9a-f]{2}/g)) {
    spans.push({ start: m.index, end: m.index + m[0].length, tag: "Double-encoding", severity: "high" });
  }
  for (const m of url.matchAll(/@/g)) {
    spans.push({ start: m.index, end: m.index + 1, tag: "Userinfo @ trick", severity: "high" });
  }
  if (psl.subdomain) {
    for (const b of brands) {
      if (psl.subdomain.includes(b) && b !== psl.domain) {
        const idx = lower.indexOf(b);
        if (idx !== -1) spans.push({ start: idx, end: idx + b.length, tag: `Spoofed brand '${b}'`, severity: "high" });
        break;
      }
    }
  }
  for (const kw of SUSPICIOUS_KEYWORDS) {
    const idx = lower.indexOf(kw);
    if (idx !== -1) {
      spans.push({ start: idx, end: idx + kw.length, tag: `Credential keyword '${kw}'`, severity: "medium" });
      if (spans.length >= 5) break;
    }
  }
  return spans;
}

function buildCounterfactual(url, feats, psl, brands) {
  if (feats.has_ip_address) {
    return `This link connects directly to raw IP '${psl.etld1}'. Legitimate services sign users in on registered domains over HTTPS.`;
  }
  const lower = url.toLowerCase();
  for (const b of brands) {
    if (lower.includes(b) && b !== psl.domain) {
      return `This URL references '${b}', but the real destination domain is '${psl.etld1}'. Official ${b} pages end in '${b}.com'.`;
    }
  }
  if (feats.has_punycode_label) {
    return `The address '${psl.etld1}' uses internationalized lookalike characters. Type the official ASCII domain manually.`;
  }
  return `Verify that '${psl.etld1}' is the exact organization you intend to visit before entering credentials.`;
}

export async function scoreStage1(rawUrl) {
  const t0 = performance.now();
  const { bundle, allowlist, brands, confusables, bloomMeta, bloom1m, bloom100k } = await loadStage1Assets();

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { url: rawUrl, verdict: "safe", calibrated_prob: 0.01, probability: 0.01, reasons: [], top_reasons: [], deterministic_spans: [], latency_ms: 0.1 };
  }

  const hostname = parsed.hostname.toLowerCase().replace(/^www\./, "").replace(/\.$/, "");
  const psl = parsePSL(hostname);

  // Stage 0: Curated Top-5K Allowlist Fast-Path
  if (
    !URL_SHORTENERS.has(hostname) &&
    allowlist.has(psl.etld1) &&
    !FREE_HOSTING_SUFFIXES.has(psl.suffix) &&
    !FREE_HOSTING_SUFFIXES.has(psl.etld1)
  ) {
    return {
      url: rawUrl,
      verdict: "safe",
      probability: 0.01,
      calibrated_prob: 0.01,
      reasons: [],
      top_reasons: [],
      deterministic_spans: [],
      counterfactual: "",
      latency_ms: Math.round((performance.now() - t0) * 10) / 10
    };
  }

  // Stage 1: 38 Canonical Features
  const decPath = recursiveDecode(parsed.pathname || "/");
  const decQuery = recursiveDecode((parsed.search || "").replace(/^\?/, ""));
  const cleanUrl = `${hostname}${decPath}${decQuery ? "?" + decQuery : ""}`;

  let confusableCount = 0;
  for (const ch of hostname) {
    if (confusables[ch] && ch.charCodeAt(0) > 127) confusableCount++;
  }

  let maxJw = 0, exactBrand = 0, brandInSub = 0;
  for (const b of brands) {
    if (psl.domain === b) { exactBrand = 1; maxJw = 1; }
    else {
      const sim = jaroWinkler(psl.domain, b);
      if (sim > maxJw) maxJw = sim;
    }
    if (psl.subdomain.includes(b) && psl.domain !== b) brandInSub = 1;
  }

  const tokens = `${decPath} ${decQuery}`.split(/[/\-_.?&=]+/).filter(Boolean);
  let tokEntStd = 0, avgMaxLen = 1;
  if (tokens.length >= 2) {
    const ents = tokens.map(entropy);
    const meanE = ents.reduce((a, b) => a + b, 0) / ents.length;
    tokEntStd = Math.sqrt(ents.reduce((a, b) => a + (b - meanE) ** 2, 0) / ents.length);
    const lens = tokens.map((t) => t.length);
    avgMaxLen = (lens.reduce((a, b) => a + b, 0) / lens.length) / Math.max(...lens);
  }

  const urlDigits = (cleanUrl.match(/\d/g) || []).length;
  const hostDigits = (hostname.match(/\d/g) || []).length;
  const subParts = psl.subdomain ? psl.subdomain.split(".").filter(Boolean) : [];
  const subTokens = psl.subdomain.split(/[.\-_]+/).filter(Boolean);
  const lowerClean = cleanUrl.toLowerCase();

  const feats = {
    url_length: cleanUrl.length,
    hostname_length: hostname.length,
    path_length: decPath.length,
    count_dots: (cleanUrl.match(/\./g) || []).length,
    count_hyphens: (cleanUrl.match(/-/g) || []).length,
    count_at: (rawUrl.match(/@/g) || []).length,
    count_qm: (cleanUrl.match(/\?/g) || []).length,
    count_and: (cleanUrl.match(/&/g) || []).length,
    count_eq: (cleanUrl.match(/=/g) || []).length,
    count_underscore: (cleanUrl.match(/_/g) || []).length,
    count_slash: (cleanUrl.match(/\//g) || []).length,
    count_digits: urlDigits,
    digit_ratio_url: urlDigits / Math.max(cleanUrl.length, 1),
    digit_ratio_host: hostDigits / Math.max(hostname.length, 1),
    count_subdomains: subParts.length,
    has_ip_address: IP_RE.test(hostname) ? 1 : 0,
    has_suspicious_keyword: [...SUSPICIOUS_KEYWORDS].some((kw) => lowerClean.includes(kw)) ? 1 : 0,
    entropy_url: entropy(cleanUrl),
    entropy_host: entropy(hostname),
    is_shortened: URL_SHORTENERS.has(hostname) || URL_SHORTENERS.has(psl.etld1) ? 1 : 0,
    has_punycode_label: hostname.split(".").some((l) => l.startsWith("xn--")) ? 1 : 0,
    uts39_mixed_script_level: confusableCount > 0 ? 2 : 0,
    confusable_char_count: confusableCount,
    skeleton_diff_ratio: confusableCount / Math.max(hostname.length, 1),
    in_tranco_100k: bloomHas(bloom100k, bloomMeta.m100k, bloomMeta.k100k, psl.etld1),
    in_tranco_1m: bloomHas(bloom1m, bloomMeta.m1m, bloomMeta.k1m, psl.etld1),
    brand_in_subdomain_not_etld: brandInSub,
    max_brand_jw_sim_etld: maxJw,
    etld_is_exact_brand_match: exactBrand,
    is_free_hosting_subdomain: FREE_HOSTING_SUFFIXES.has(psl.suffix) || FREE_HOSTING_SUFFIXES.has(psl.etld1) ? 1 : 0,
    percent_encoded_chars: (rawUrl.match(PCT_RE) || []).length,
    double_encoded_flag: rawUrl.toLowerCase().includes("%25") ? 1 : 0,
    invisible_unicode_flag: INVISIBLE_RE.test(rawUrl) ? 1 : 0,
    path_token_entropy_std: tokEntStd,
    avg_to_max_token_len_ratio: avgMaxLen,
    subdomain_has_suspicious_token: subTokens.some((t) => SUSPICIOUS_KEYWORDS.has(t)) ? 1 : 0,
    tld_te: bundle.te.tld[psl.tld] ?? bundle.te.default_mean,
    public_suffix_te: bundle.te.public_suffix[psl.suffix] ?? bundle.te.default_mean
  };

  // Run LightGBM + EBM in pure JS
  const xVec = bundle.feature_order.map((f) => feats[f] ?? 0);
  let lgbRaw = 0;
  for (let i = 0; i < bundle.lgb_trees.length; i++) lgbRaw += evalLgbTree(bundle.lgb_trees[i], xVec);
  const lgbProb = 1 / (1 + Math.exp(-Math.max(-30, Math.min(30, lgbRaw))));
  const { prob: ebmProb, contribs } = evalEbm(bundle.ebm, feats);
  const { prob, verdict } = interpGate(bundle.stage1_gate, [lgbProb, ebmProb]);

  // Top-3 EBM additive explanations
  const filtered = contribs
    .filter(([name, val]) => {
      if (val <= 0) return false;
      if ((name === "in_tranco_1m" || name === "in_tranco_100k") && feats[name] === 1) return false;
      if (name in MIN_EXPLAIN && feats[name] < MIN_EXPLAIN[name]) return false;
      return true;
    })
    .sort((a, b) => b[1] - a[1]);

  const maxImp = filtered[0]?.[1] || 1;
  const topReasons = filtered.slice(0, 3).map(([f, v]) => ({
    feature: f,
    impact: Math.round(v * 1000) / 1000,
    bar_pct: Math.min(100, Math.max(14, Math.round((v / maxImp) * 100))),
    text: REASON_TRANSLATIONS[f] || f
  }));

  return {
    url: rawUrl,
    verdict,
    probability: Math.round(prob * 10000) / 10000,
    calibrated_prob: Math.round(prob * 10000) / 10000,
    lgb_prob: lgbProb,
    ebm_prob: ebmProb,
    reasons: topReasons.map((r) => r.text),
    top_reasons: topReasons,
    deterministic_spans: verdict !== "safe" ? locateSpans(rawUrl, brands, psl) : [],
    counterfactual: verdict !== "safe" ? buildCounterfactual(rawUrl, feats, psl, brands) : "",
    latency_ms: Math.round((performance.now() - t0) * 10) / 10
  };
}