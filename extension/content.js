let activePayload = null;
let domObserver = null;

chrome.runtime.onMessage.addListener((msg) => {
  if (msg.action === "SHOW_WARNING") {
    window.stop();
    activePayload = msg.payload;
    renderOverlay(msg.payload);
  } else if (msg.action === "SHOW_CAUTION") {
    activePayload = msg.payload;
    renderCautionBanner(msg.payload);
    startDomBitbSensor(msg.payload);
  }
});

function escapeHTML(str) {
  return String(str ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[c]));
}

function getRootDomain(hostname) {
  const parts = String(hostname || "").toLowerCase().replace(/^www\./, "").split(".").filter(Boolean);
  if (parts.length <= 2) return parts.join(".");
  // Handle common 2-part ccTLDs like co.uk, com.au, co.in
  const lastTwo = parts.slice(-2).join(".");
  if (/^(co|com|org|net|gov|ac|edu)\.[a-z]{2}$/.test(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join(".");
  }
  return lastTwo;
}

/* ==================== ZERO-NETWORK DOM & BITB SENSOR ==================== */
const SPOOFED_SSO_HOSTS = [
  "accounts.google.com",
  "login.microsoftonline.com",
  "login.live.com",
  "appleid.apple.com",
  "www.paypal.com",
  "paypal.com/signin",
  "github.com/login",
  "www.facebook.com/login",
  "signin.aws.amazon.com",
  "okta.com"
];

function inspectDomForThreats() {
  const findings = [];
  const pageHost = window.location.hostname.toLowerCase();
  const pageRoot = getRootDomain(pageHost);

  // 1. Cross-Origin or Dangerous-Scheme Password Forms
  const pwInputs = document.querySelectorAll('input[type="password"]');
  for (const input of pwInputs) {
    const form = input.closest("form");
    if (!form) continue;
    const rawAction = (form.getAttribute("action") || "").trim();
    if (!rawAction) continue;

    if (/^(mailto:|data:|javascript:)/i.test(rawAction)) {
      findings.push(`Password form submits credentials via unsafe handler (${rawAction.split(":")[0]}:).`);
      break;
    }
    try {
      const targetUrl = new URL(rawAction, window.location.href);
      const targetRoot = getRootDomain(targetUrl.hostname);
      if (targetRoot && pageRoot && targetRoot !== pageRoot) {
        findings.push(
          `Cross-origin credential theft detected: password form on '${pageRoot}' submits directly to '${targetRoot}'.`
        );
        break;
      }
    } catch (_) {}
  }

  // 2. Browser-in-the-Browser (BitB) Fake SSO Window Detection
  const candidates = document.querySelectorAll("div, section, dialog, aside");
  for (const el of candidates) {
    if (el.id === "snist-phish-overlay" || el.id === "snist-caution-banner") continue;
    const style = window.getComputedStyle(el);
    if (style.display === "none" || style.visibility === "hidden") continue;
    const isFloating = style.position === "fixed" || style.position === "absolute";
    const zIndex = parseInt(style.zIndex, 10) || 0;
    if (!isFloating || zIndex < 100) continue;

    const text = (el.innerText || "").slice(0, 1500).toLowerCase();
    const matchedSso = SPOOFED_SSO_HOSTS.find((h) => text.includes(h) && !pageHost.endsWith(h.split("/")[0]));
    if (!matchedSso) continue;

    const hasCredOrFrame = Boolean(
      el.querySelector('input[type="password"], input[type="email"], iframe')
    );
    const hasFakeChrome =
      /https?:\/\//.test(text) ||
      /[×✕✖]/.test(text) ||
      Boolean(el.querySelector('[class*="titlebar"], [class*="address"], [class*="url-bar"], [class*="padlock"]'));

    if (hasCredOrFrame && hasFakeChrome) {
      findings.push(
        `Browser-in-the-Browser (BitB) fake popup detected: floating overlay mimics '${matchedSso}' inside '${pageHost}'.`
      );
      break;
    }
  }

  return findings;
}

function startDomBitbSensor(basePayload) {
  const check = () => {
    if (document.getElementById("snist-phish-overlay")) return true;
    const domFindings = inspectDomForThreats();
    if (!domFindings.length) return false;

    const escalated = {
      ...basePayload,
      verdict: "phishing",
      calibrated_prob: Math.max(basePayload.calibrated_prob ?? 0.5, 0.96),
      probability: Math.max(basePayload.probability ?? 0.5, 0.96),
      dom_escalated: true,
      reasons: [...domFindings, ...(basePayload.reasons || [])].slice(0, 3),
      top_reasons: [
        ...domFindings.map((t) => ({ feature: "dom_bitb_sensor", impact: 5.0, bar_pct: 100, text: t })),
        ...(basePayload.top_reasons || [])
      ].slice(0, 3),
      counterfactual:
        "Genuine OAuth/SSO sign-ins open in a real browser window whose native Edge address bar matches the identity provider—never inside an in-page floating box."
    };

    if (domObserver) {
      domObserver.disconnect();
      domObserver = null;
    }
    chrome.runtime.sendMessage({ action: "DOM_ESCALATION", payload: escalated });
    renderOverlay(escalated);
    return true;
  };

  const arm = () => {
    if (check()) return;
    if (!document.body) return;
    domObserver = new MutationObserver(() => check());
    domObserver.observe(document.body, { childList: true, subtree: true });
    // Auto-stop watching after 15 seconds to keep zero idle CPU overhead
    setTimeout(() => {
      if (domObserver) {
        domObserver.disconnect();
        domObserver = null;
      }
    }, 15000);
  };

  if (document.readyState === "loading") {
    window.addEventListener("DOMContentLoaded", arm, { once: true });
  } else {
    arm();
  }
}

/* ==================== DUAL-LAYER XAI RENDERERS ==================== */
function highlightUrlHTML(url, spans = []) {
  const safeUrl = String(url ?? "");
  if (!Array.isArray(spans) || !spans.length) return escapeHTML(safeUrl);

  const sorted = [...spans]
    .filter((sp) => typeof sp.start === "number" && typeof sp.end === "number")
    .sort((a, b) => a.start - b.start);

  let out = "";
  let cursor = 0;

  for (const sp of sorted) {
    const start = Math.max(0, Math.min(sp.start, safeUrl.length));
    const end = Math.max(0, Math.min(sp.end, safeUrl.length));
    if (start < cursor || end <= start) continue;

    out += escapeHTML(safeUrl.slice(cursor, start));
    const color =
      sp.severity === "high" ? "#dc2626" :
      sp.severity === "neural" ? "#9333ea" : "#d97706";
    const tag = escapeHTML(sp.tag || "Suspicious URL segment");
    out += `<mark style="background:${color};color:#fff;padding:1px 4px;border-radius:3px;font-weight:600;" title="${tag}">${escapeHTML(safeUrl.slice(start, end))}</mark>`;
    cursor = end;
  }

  return out + escapeHTML(safeUrl.slice(cursor));
}

function renderRiskBarsHTML(payload) {
  const items = Array.isArray(payload.top_reasons) && payload.top_reasons.length
    ? payload.top_reasons
    : (payload.reasons || ["High-risk structural URL anomalies detected."]).map((text) => ({
        text, bar_pct: 75
      }));

  return items.map((item) => {
    const pct = Math.min(100, Math.max(12, Number(item.bar_pct) || 70));
    const barColor = item.feature === "dom_bitb_sensor" ? "#ef4444" : "#f97316";
    return `
      <div style="margin-bottom:10px;">
        <div style="font-size:13px; color:#f1f5f9; margin-bottom:4px;">${escapeHTML(item.text)}</div>
        <div style="background:#1e293b; height:6px; border-radius:999px; overflow:hidden;">
          <div style="background:${barColor}; width:${pct}%; height:100%; border-radius:999px;"></div>
        </div>
      </div>
    `;
  }).join("");
}

function renderOverlay(payload) {
  if (document.getElementById("snist-phish-overlay")) return;

  const existingBanner = document.getElementById("snist-caution-banner");
  if (existingBanner) existingBanner.remove();

  const container = document.createElement("div");
  container.id = "snist-phish-overlay";
  container.style.cssText =
    "position:fixed; top:0; left:0; width:100vw; height:100vh; z-index:2147483647;";

  const shadow = container.attachShadow({ mode: "closed" });
  const rawProb = payload.calibrated_prob ?? payload.probability ?? 0;
  const riskScore = Math.round(rawProb * 100);
  const cnnBadge = typeof payload.char_cnn_prob === "number"
    ? `<span style="background:#7e22ce; color:#fff; padding:4px 10px; border-radius:999px; font-size:11px; font-weight:700; margin-left:8px;">Char-CNN: ${Math.round(payload.char_cnn_prob * 100)}%</span>`
    : "";
  const domBadge = payload.dom_escalated
    ? `<span style="background:#b91c1c; color:#fff; padding:4px 10px; border-radius:999px; font-size:11px; font-weight:700; margin-left:8px;">DOM / BitB Triggered</span>`
    : "";
  const urlHtml = highlightUrlHTML(payload.url, payload.deterministic_spans);
  const barsHtml = renderRiskBarsHTML(payload);
  const cfHtml = payload.counterfactual
    ? `<div style="background:#0c4a6e; border-left:3px solid #38bdf8; padding:10px 12px; border-radius:6px; margin-bottom:20px; font-size:13px; color:#e0f2fe; line-height:1.45;">
         <strong style="color:#7dd3fc;">How to verify:</strong> ${escapeHTML(payload.counterfactual)}
       </div>`
    : "";

  shadow.innerHTML = `
    <div style="background:#0f172a; width:100%; height:100%; display:flex; align-items:center; justify-content:center; font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif; padding:20px; box-sizing:border-box;">
      <div style="background:#1e293b; border:2px solid #ef4444; border-radius:12px; padding:28px; max-width:650px; width:100%; color:#f8fafc; box-shadow:0 25px 50px -12px rgba(0,0,0,0.7);">
        <div style="display:flex; flex-wrap:wrap; align-items:center; gap:4px;">
          <span style="background:#ef4444; color:#fff; padding:4px 10px; border-radius:999px; font-size:12px; font-weight:700; text-transform:uppercase;">Phishing Risk: ${riskScore}%</span>
          ${cnnBadge}${domBadge}
        </div>
        <h1 style="margin:14px 0 6px 0; font-size:23px;">Dangerous Website Intercepted</h1>
        <p style="color:#94a3b8; font-size:13px; line-height:1.5; margin:0 0 12px 0;">Highlighted segments indicate structural (<span style="color:#f87171;">red</span>/<span style="color:#fbbf24;">amber</span>) or neural Char-CNN (<span style="color:#c084fc;">purple</span>) phishing cues.</p>
        <div style="background:#020617; border:1px solid #334155; padding:10px 12px; border-radius:8px; margin-bottom:14px; word-break:break-all; font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:13px; color:#e2e8f0; line-height:1.55;">
          ${urlHtml}
        </div>
        <div style="background:#0f172a; padding:14px 16px; border-radius:8px; margin-bottom:14px;">
          <h4 style="margin:0 0 10px 0; font-size:12px; text-transform:uppercase; letter-spacing:0.04em; color:#94a3b8;">Top Additive Risk Drivers</h4>
          ${barsHtml}
        </div>
        ${cfHtml}
        <div style="display:flex; gap:12px;">
          <button id="backBtn" style="flex:1; background:#3b82f6; color:#fff; border:none; padding:12px 20px; border-radius:6px; cursor:pointer; font-size:14px; font-weight:600;">Return to Safety</button>
          <button id="proceedBtn" style="flex:1; background:transparent; color:#94a3b8; border:1px solid #475569; padding:12px 20px; border-radius:6px; cursor:pointer; font-size:14px;">Proceed Anyway</button>
        </div>
      </div>
    </div>
  `;

  const mount = () => {
    if (!document.getElementById("snist-phish-overlay")) {
      document.documentElement.appendChild(container);
      shadow.getElementById("backBtn").addEventListener("click", () => window.history.back());
      shadow.getElementById("proceedBtn").addEventListener("click", () => container.remove());
    }
  };

  if (document.documentElement) mount();
  else window.addEventListener("DOMContentLoaded", mount);
}

function renderCautionBanner(payload) {
  if (document.getElementById("snist-caution-banner") || document.getElementById("snist-phish-overlay")) return;

  const host = document.createElement("div");
  host.id = "snist-caution-banner";
  host.style.cssText = "position:fixed; top:0; left:0; width:100vw; z-index:2147483647;";

  const shadow = host.attachShadow({ mode: "closed" });
  const rawProb = payload.calibrated_prob ?? payload.probability ?? 0;
  const score = Math.round(rawProb * 100);
  const urlHtml = highlightUrlHTML(payload.url, payload.deterministic_spans);
  const topReason = escapeHTML((payload.reasons || [])[0] || "Verify domain before entering credentials.");

  shadow.innerHTML = `
    <div style="background:#451a03; color:#fef3c7; border-bottom:2px solid #f59e0b; padding:10px 18px; font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif; display:flex; align-items:center; justify-content:space-between; gap:12px; box-shadow:0 4px 12px rgba(0,0,0,0.4);">
      <div style="font-size:13px; line-height:1.4; word-break:break-word;">
        <strong style="color:#fbbf24;">Suspicious Link (${score}% Risk — DOM Sensor Active):</strong>
        <code style="background:#1c1917; padding:2px 6px; border-radius:4px; margin-left:6px; font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;">${urlHtml}</code>
        <span style="margin-left:8px; opacity:0.92;">${topReason}</span>
      </div>
      <button id="dismiss-caution" style="background:#f59e0b; color:#111; border:none; border-radius:4px; padding:5px 12px; font-weight:600; cursor:pointer; flex-shrink:0;">Dismiss</button>
    </div>
  `;

  const mount = () => {
    if (!document.getElementById("snist-caution-banner") && !document.getElementById("snist-phish-overlay")) {
      document.documentElement.appendChild(host);
      shadow.getElementById("dismiss-caution").addEventListener("click", () => host.remove());
    }
  };

  if (document.documentElement) mount();
  else window.addEventListener("DOMContentLoaded", mount);
}