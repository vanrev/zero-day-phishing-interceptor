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

  const isPhish = data.verdict === "phishing";
  const pct = Math.round(data.probability * 100);
  const reasons = (data.reasons || []).map((r) => `<li>${r}</li>`).join("");

  container.innerHTML = `
    <div class="badge ${isPhish ? "danger" : "safe"}">${isPhish ? "PHISHING" : "LEGITIMATE"} (${pct}% Risk)</div>
    <div class="url">${data.url}</div>
    <strong>Top SHAP Contributors:</strong>
    <ul>${reasons || "<li>Normal URL structure</li>"}</ul>
    ${data.latency_ms ? `<div class="meta">Inference Latency: ${data.latency_ms} ms</div>` : ""}
  `;
});