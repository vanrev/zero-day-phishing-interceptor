document.addEventListener("DOMContentLoaded", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const container = document.getElementById("content");

  if (!tab || !tab.url || !tab.url.startsWith("http")) {
    container.innerHTML = `<div class="url">Open an HTTP/HTTPS webpage to inspect its URL.</div>`;
    return;
  }

  const stored = await chrome.storage.session.get(`tab_${tab.id}`);
  const data = stored[`tab_${tab.id}`];

  if (!data) {
    container.innerHTML = `<div class="url">${tab.url}</div><div>Reload page to run inspection.</div>`;
    return;
  }

  if (data.error) {
    container.innerHTML = `<div class="badge danger">Offline</div><div class="url">${data.error}</div>`;
    return;
  }

  const verdict = data.verdict || "safe";
  const badgeClass = verdict === "phishing" ? "danger" : verdict === "suspicious" ? "warning" : "safe";
  const badgeLabel = verdict === "phishing" ? "PHISHING" : verdict === "suspicious" ? "SUSPICIOUS" : "SAFE";
  const badgeStyle = verdict === "suspicious" ? 'style="background:#d97706;color:#fff;"' : "";
  const rawProb = data.calibrated_prob ?? data.probability ?? 0;
  const pct = Math.round(rawProb * 100);
  const cnnMeta = typeof data.char_cnn_prob === "number"
    ? ` | Char-CNN: ${Math.round(data.char_cnn_prob * 100)}%`
    : "";
  const reasons = (data.reasons || []).map((r) => `<li>${r}</li>`).join("");

  container.innerHTML = `
    <div class="badge ${badgeClass}" ${badgeStyle}>${badgeLabel} (${pct}% Risk)</div>
    <div class="url">${data.url}</div>
    <strong>Top Explainability Contributors:</strong>
    <ul>${reasons || "<li>Normal URL structure</li>"}</ul>
    ${data.counterfactual ? `<div class="meta" style="color:#7dd3fc;">${data.counterfactual}</div>` : ""}
    ${data.latency_ms ? `<div class="meta">Latency: ${data.latency_ms} ms${cnnMeta}</div>` : ""}
  `;
});