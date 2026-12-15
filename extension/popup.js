function escapeHTML(str) {
  return String(str ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[c]));
}

document.addEventListener("DOMContentLoaded", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const container = document.getElementById("content");

  if (!tab || !tab.url || !tab.url.startsWith("http")) {
    container.innerHTML = `<div class="section"><p class="muted">Open any webpage to inspect it.</p></div>`;
    return;
  }

  const stored = await chrome.storage.session.get(`tab_${tab.id}`);
  const data = stored[`tab_${tab.id}`];

  if (!data) {
    container.innerHTML = `
      <div class="section">
        <p class="muted">Reload this page to run inspection.</p>
        <div class="host">${escapeHTML(tab.url)}</div>
      </div>
    `;
    return;
  }

  if (data.error) {
    container.innerHTML = `
      <div class="section danger">
        <div class="status-row"><span class="state"><span class="dot"></span>Error</span></div>
        <p class="muted" style="margin-top:6px;">${escapeHTML(data.error)}</p>
      </div>
    `;
    return;
  }

  const verdict = data.verdict || "safe";
  const cls = verdict === "phishing" ? "danger" : verdict === "suspicious" ? "warning" : "safe";
  const title = verdict === "phishing" ? "Blocked" : verdict === "suspicious" ? "Caution" : "Safe";
  const listCls = verdict === "phishing" ? "danger-list" : verdict === "suspicious" ? "warn-list" : "";
  const pct = Math.round((data.calibrated_prob ?? data.probability ?? 0) * 100);

  let hostLabel = data.url;
  try { hostLabel = new URL(data.url).hostname; } catch (_) {}

  const reasons = Array.isArray(data.reasons) ? data.reasons.slice(0, 3) : [];
  const reasonsBlock = reasons.length
    ? `<div class="section"><div class="label">Why it was flagged</div><ul class="${listCls}">${reasons.map((r) => `<li>${escapeHTML(r)}</li>`).join("")}</ul></div>`
    : `<div class="section"><p class="muted">No threats detected on this domain.</p></div>`;

  const leftMeta = data.latency_ms != null ? `${data.latency_ms} ms · On-device` : "On-device";
  const rightMeta = typeof data.char_cnn_prob === "number"
    ? `CNN ${Math.round(data.char_cnn_prob * 100)}%`
    : "";

  container.innerHTML = `
    <div class="section ${cls}">
      <div class="status-row">
        <span class="state"><span class="dot"></span>${title}</span>
        <span class="pct">${pct}% risk</span>
      </div>
      <div class="host" title="${escapeHTML(data.url)}">${escapeHTML(hostLabel)}</div>
    </div>
    ${reasonsBlock}
    <div class="footer">
      <span>${escapeHTML(leftMeta)}</span>
      <span>${escapeHTML(rightMeta)}</span>
    </div>
  `;
});
// END popup.js