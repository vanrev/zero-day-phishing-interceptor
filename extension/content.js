chrome.runtime.onMessage.addListener((msg) => {
  if (msg.action === "SHOW_WARNING") {
    window.stop(); // Immediately halt remaining sub-resource loads behind overlay
    renderOverlay(msg.payload);
  } else if (msg.action === "SHOW_CAUTION") {
    renderCautionBanner(msg.payload);
  }
});

function escapeHTML(str) {
  return String(str ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  }[c]));
}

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
    const color = sp.severity === "high" ? "#dc2626" : "#d97706";
    const tag = escapeHTML(sp.tag || "Suspicious URL segment");
    out += `<mark style="background:${color};color:#fff;padding:1px 4px;border-radius:3px;font-weight:600;" title="${tag}">${escapeHTML(safeUrl.slice(start, end))}</mark>`;
    cursor = end;
  }

  return out + escapeHTML(safeUrl.slice(cursor));
}

function renderOverlay(payload) {
  if (document.getElementById("snist-phish-overlay")) return;

  // Remove any existing caution banner if escalating to a full block
  const existingBanner = document.getElementById("snist-caution-banner");
  if (existingBanner) existingBanner.remove();

  const container = document.createElement("div");
  container.id = "snist-phish-overlay";
  container.style.cssText =
    "position:fixed; top:0; left:0; width:100vw; height:100vh; z-index:2147483647;";

  const shadow = container.attachShadow({ mode: "closed" });
  const reasons = Array.isArray(payload.reasons) && payload.reasons.length
    ? payload.reasons
    : ["High-risk structural URL anomalies detected by conformal ensemble."];
  const reasonsHTML = reasons.map((r) => `<li>${escapeHTML(r)}</li>`).join("");
  const rawProb = payload.calibrated_prob ?? payload.probability ?? 0;
  const riskScore = Math.round(rawProb * 100);
  const urlHtml = highlightUrlHTML(payload.url, payload.deterministic_spans);

  shadow.innerHTML = `
    <div style="background:#0f172a; width:100%; height:100%; display:flex; align-items:center; justify-content:center; font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif; padding:20px; box-sizing:border-box;">
      <div style="background:#1e293b; border:2px solid #ef4444; border-radius:12px; padding:32px; max-width:620px; width:100%; color:#f8fafc; box-shadow:0 25px 50px -12px rgba(0,0,0,0.7);">
        <span style="background:#ef4444; color:#fff; padding:4px 10px; border-radius:999px; font-size:12px; font-weight:700; text-transform:uppercase;">Phishing Risk: ${riskScore}%</span>
        <h1 style="margin:16px 0 8px 0; font-size:24px;">Dangerous Website Intercepted</h1>
        <p style="color:#94a3b8; font-size:14px; line-height:1.5; margin:0 0 14px 0;">Zero-Day Phishing Interceptor detected structural URL anomalies indicative of a credential-theft attempt.</p>
        <div style="background:#020617; border:1px solid #334155; padding:10px 12px; border-radius:8px; margin-bottom:16px; word-break:break-all; font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:13px; color:#e2e8f0; line-height:1.5;">
          ${urlHtml}
        </div>
        <div style="background:#0f172a; padding:16px; border-radius:8px; margin-bottom:24px;">
          <h4 style="margin:0 0 10px 0; font-size:13px; color:#cbd5e1;">Top-3 Explainability Reasons:</h4>
          <ul style="color:#f87171; margin:0; padding-left:20px; font-size:14px; line-height:1.6;">${reasonsHTML}</ul>
        </div>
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

  if (document.documentElement) {
    mount();
  } else {
    window.addEventListener("DOMContentLoaded", mount);
  }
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
        <strong style="color:#fbbf24;">Suspicious Link (${score}% Risk — Conformal Caution):</strong>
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

  if (document.documentElement) {
    mount();
  } else {
    window.addEventListener("DOMContentLoaded", mount);
  }
}