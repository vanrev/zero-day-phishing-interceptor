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
  const lastTwo = parts.slice(-2).join(".");
  if (/^(co|com|org|net|gov|ac|edu)\.[a-z]{2}$/.test(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join(".");
  }
  return lastTwo;
}

/* ==================== ZERO-NETWORK DOM & BITB SENSOR ==================== */
const SPOOFED_SSO_HOSTS = [
  "accounts.google.com", "login.microsoftonline.com", "login.live.com",
  "appleid.apple.com", "www.paypal.com", "paypal.com/signin",
  "github.com/login", "www.facebook.com/login", "signin.aws.amazon.com", "okta.com"
];

function inspectDomForThreats() {
  const findings = [];
  const pageHost = window.location.hostname.toLowerCase();
  const pageRoot = getRootDomain(pageHost);

  for (const input of document.querySelectorAll('input[type="password"]')) {
    const form = input.closest("form");
    if (!form) continue;
    const rawAction = (form.getAttribute("action") || "").trim();
    if (!rawAction) continue;

    if (/^(mailto:|data:|javascript:)/i.test(rawAction)) {
      findings.push(`Password form uses an unsafe submission handler (${rawAction.split(":")[0]}:).`);
      break;
    }
    try {
      const targetRoot = getRootDomain(new URL(rawAction, window.location.href).hostname);
      if (targetRoot && pageRoot && targetRoot !== pageRoot) {
        findings.push(`Password form on '${pageRoot}' submits credentials to '${targetRoot}'.`);
        break;
      }
    } catch (_) {}
  }

  for (const el of document.querySelectorAll("div, section, dialog, aside")) {
    if (el.id === "snist-phish-overlay" || el.id === "snist-caution-banner") continue;
    const style = window.getComputedStyle(el);
    if (style.display === "none" || style.visibility === "hidden") continue;
    const isFloating = style.position === "fixed" || style.position === "absolute";
    if (!isFloating || (parseInt(style.zIndex, 10) || 0) < 100) continue;

    const text = (el.innerText || "").slice(0, 1500).toLowerCase();
    const matchedSso = SPOOFED_SSO_HOSTS.find((h) => text.includes(h) && !pageHost.endsWith(h.split("/")[0]));
    if (!matchedSso) continue;

    const hasCredOrFrame = Boolean(el.querySelector('input[type="password"], input[type="email"], iframe'));
    const hasFakeChrome = /https?:\/\//.test(text) || /[×✕✖]/.test(text) ||
      Boolean(el.querySelector('[class*="titlebar"], [class*="address"], [class*="url-bar"], [class*="padlock"]'));

    if (hasCredOrFrame && hasFakeChrome) {
      findings.push(`Fake in-page login popup mimics '${matchedSso}' inside '${pageHost}'.`);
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
      counterfactual:
        "Legitimate sign-ins open in a native browser window whose address bar matches the provider."
    };

    if (domObserver) { domObserver.disconnect(); domObserver = null; }
    chrome.runtime.sendMessage({ action: "DOM_ESCALATION", payload: escalated });
    renderOverlay(escalated);
    return true;
  };

  const arm = () => {
    if (check() || !document.body) return;
    domObserver = new MutationObserver(() => check());
    domObserver.observe(document.body, { childList: true, subtree: true });
    setTimeout(() => { if (domObserver) { domObserver.disconnect(); domObserver = null; } }, 15000);
  };

  if (document.readyState === "loading") window.addEventListener("DOMContentLoaded", arm, { once: true });
  else arm();
}

/* ==================== DARK-BLUE MINIMALIST RENDERERS ==================== */
function highlightUrlHTML(url, spans = []) {
  const safeUrl = String(url ?? "");
  if (!Array.isArray(spans) || !spans.length) return escapeHTML(safeUrl);

  const sorted = [...spans]
    .filter((sp) => typeof sp.start === "number" && typeof sp.end === "number")
    .sort((a, b) => a.start - b.start);

  let out = "", cursor = 0;
  for (const sp of sorted) {
    const start = Math.max(0, Math.min(sp.start, safeUrl.length));
    const end = Math.max(0, Math.min(sp.end, safeUrl.length));
    if (start < cursor || end <= start) continue;

    out += escapeHTML(safeUrl.slice(cursor, start));
    const cls = sp.severity === "high" ? "hl-hi" : sp.severity === "neural" ? "hl-nn" : "hl-md";
    out += `<mark class="${cls}" title="${escapeHTML(sp.tag || "Flagged segment")}">${escapeHTML(safeUrl.slice(start, end))}</mark>`;
    cursor = end;
  }
  return out + escapeHTML(safeUrl.slice(cursor));
}

function renderOverlay(payload) {
  if (document.getElementById("snist-phish-overlay")) return;
  document.getElementById("snist-caution-banner")?.remove();

  const container = document.createElement("div");
  container.id = "snist-phish-overlay";
  container.style.cssText = "position:fixed;inset:0;width:100vw;height:100vh;z-index:2147483647;";

  const shadow = container.attachShadow({ mode: "closed" });
  const riskScore = Math.round((payload.calibrated_prob ?? payload.probability ?? 0) * 100);
  const urlHtml = highlightUrlHTML(payload.url, payload.deterministic_spans);
  const reasons = (Array.isArray(payload.reasons) && payload.reasons.length
    ? payload.reasons
    : ["Suspicious URL structure detected."]
  ).slice(0, 3);
  const reasonsHtml = reasons.map((r) => `<li>${escapeHTML(r)}</li>`).join("");

  const cnnText = typeof payload.char_cnn_prob === "number" ? `${Math.round(payload.char_cnn_prob * 100)}%` : "Not required";
  const latencyText = payload.latency_ms != null ? `${payload.latency_ms} ms` : "—";
  const domText = payload.dom_escalated ? "Triggered" : "No trigger";
  const cfRow = payload.counterfactual
    ? `<div class="cf">${escapeHTML(payload.counterfactual)}</div>`
    : "";

  shadow.innerHTML = `
    <style>
      * { box-sizing: border-box; }
      .page {
        width: 100%; height: 100%; padding: 32px 24px;
        background: #0f172a; color: #f8fafc;
        display: flex; align-items: center; justify-content: center;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
        -webkit-font-smoothing: antialiased;
      }
      .wrap { width: 100%; max-width: 500px; }
      .head { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 18px; }
      .title-row { display: flex; align-items: center; gap: 10px; }
      .shield { color: #f87171; flex-shrink: 0; display: flex; }
      h1 { margin: 0; font-size: 20px; font-weight: 600; letter-spacing: -0.015em; color: #f8fafc; }
      .risk {
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 12px; font-weight: 600; color: #fca5a5;
        background: rgba(239, 68, 68, 0.14);
        border: 1px solid rgba(239, 68, 68, 0.25);
        padding: 3px 8px; border-radius: 5px;
      }
      .url {
        background: #0b1120; border: 1px solid #1e293b; border-radius: 7px;
        padding: 10px 12px; margin-bottom: 22px;
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 12.5px; line-height: 1.55; color: #cbd5e1; word-break: break-all;
      }
      mark { background: transparent; padding: 0 2px; border-radius: 2px; cursor: help; font-weight: 600; }
      .hl-hi { color: #fca5a5; background: rgba(239, 68, 68, 0.20); }
      .hl-md { color: #fde68a; background: rgba(245, 158, 11, 0.18); }
      .hl-nn { color: #d8b4fe; background: rgba(168, 85, 247, 0.20); }

      .label {
        font-size: 11px; font-weight: 600; text-transform: uppercase;
        letter-spacing: 0.06em; color: #64748b; margin-bottom: 10px;
      }
      ul { list-style: none; margin: 0 0 26px; padding: 0; display: flex; flex-direction: column; gap: 9px; }
      li {
        position: relative; padding-left: 14px;
        font-size: 13.5px; line-height: 1.45; color: #e2e8f0;
      }
      li::before {
        content: ""; position: absolute; left: 0; top: 8px;
        width: 5px; height: 5px; border-radius: 50%; background: #ef4444;
      }

      .actions { display: flex; align-items: center; gap: 18px; }
      .btn-back {
        background: #3b82f6; color: #ffffff; border: none;
        padding: 9px 18px; border-radius: 6px;
        font-size: 13.5px; font-weight: 600; cursor: pointer;
      }
      .btn-back:hover { background: #2563eb; }
      .btn-skip {
        background: none; border: none; padding: 6px 2px;
        color: #94a3b8; font-size: 13px; cursor: pointer;
      }
      .btn-skip:hover { color: #e2e8f0; text-decoration: underline; }

      details {
        margin-top: 26px; padding-top: 14px;
        border-top: 1px solid #1e293b; font-size: 12px; color: #64748b;
      }
      summary { cursor: pointer; user-select: none; list-style: none; display: inline-block; }
      summary::-webkit-details-marker { display: none; }
      summary:hover { color: #94a3b8; }
      .meta-body { margin-top: 10px; display: flex; flex-direction: column; gap: 8px; }
      .meta-row {
        display: flex; gap: 16px; flex-wrap: wrap;
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 11.5px; color: #94a3b8;
      }
      .cf { font-size: 12px; line-height: 1.45; color: #cbd5e1; }
    </style>
    <div class="page">
      <div class="wrap">
        <div class="head">
          <div class="title-row">
            <span class="shield">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                <line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>
              </svg>
            </span>
            <h1>Phishing site blocked</h1>
          </div>
          <span class="risk">${riskScore}% risk</span>
        </div>

        <div class="url">${urlHtml}</div>

        <div class="label">Why it was flagged</div>
        <ul>${reasonsHtml}</ul>

        <div class="actions">
          <button id="backBtn" class="btn-back">Go back</button>
          <button id="proceedBtn" class="btn-skip">Continue anyway</button>
        </div>

        <details>
          <summary>Details ▾</summary>
          <div class="meta-body">
            ${cfRow}
            <div class="meta-row">
              <span>Latency: ${escapeHTML(latencyText)}</span>
              <span>Char-CNN: ${escapeHTML(cnnText)}</span>
              <span>DOM sensor: ${escapeHTML(domText)}</span>
            </div>
          </div>
        </details>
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
  host.style.cssText = "position:fixed;top:10px;left:50%;transform:translateX(-50%);width:calc(100vw - 24px);max-width:680px;z-index:2147483647;";

  const shadow = host.attachShadow({ mode: "closed" });
  const score = Math.round((payload.calibrated_prob ?? payload.probability ?? 0) * 100);
  const topReason = escapeHTML((payload.reasons || [])[0] || "Verify this domain before entering credentials.");

  shadow.innerHTML = `
    <style>
      * { box-sizing: border-box; }
      .bar {
        background: #0f172a; color: #f8fafc;
        border: 1px solid #1e293b; border-left: 3px solid #f59e0b;
        border-radius: 7px; padding: 9px 12px;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
        display: flex; align-items: center; justify-content: space-between; gap: 12px;
        box-shadow: 0 8px 24px rgba(2, 6, 23, 0.55);
      }
      .copy { font-size: 12.5px; line-height: 1.35; min-width: 0; }
      .tag { color: #fbbf24; font-weight: 600; margin-right: 8px; }
      .msg { color: #cbd5e1; }
      button {
        background: none; border: none; color: #64748b;
        font-size: 16px; line-height: 1; padding: 2px 6px;
        cursor: pointer; border-radius: 4px; flex-shrink: 0;
      }
      button:hover { color: #f8fafc; background: #1e293b; }
    </style>
    <div class="bar">
      <div class="copy"><span class="tag">Caution (${score}%)</span><span class="msg">${topReason}</span></div>
      <button id="dismiss-caution" title="Dismiss">&times;</button>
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
// END content.js