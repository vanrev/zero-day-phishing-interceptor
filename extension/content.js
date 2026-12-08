chrome.runtime.onMessage.addListener((msg) => {
  if (msg.action === "SHOW_WARNING") {
    renderOverlay(msg.payload);
  }
});

function renderOverlay(payload) {
  if (document.getElementById("snist-phish-overlay")) return;

  const container = document.createElement("div");
  container.id = "snist-phish-overlay";
  container.style.cssText =
    "position:fixed; top:0; left:0; width:100vw; height:100vh; z-index:2147483647;";

  const shadow = container.attachShadow({ mode: "closed" });
  const reasonsHTML = payload.reasons.map((r) => `<li>${r}</li>`).join("");
  const riskScore = Math.round(payload.probability * 100);

  shadow.innerHTML = `
    <div style="background:#0f172a; width:100%; height:100%; display:flex; align-items:center; justify-content:center; font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif; padding:20px; box-sizing:border-box;">
      <div style="background:#1e293b; border:2px solid #ef4444; border-radius:12px; padding:32px; max-width:600px; width:100%; color:#f8fafc; box-shadow:0 25px 50px -12px rgba(0,0,0,0.7);">
        <span style="background:#ef4444; color:#fff; padding:4px 10px; border-radius:999px; font-size:12px; font-weight:700; text-transform:uppercase;">Phishing Risk: ${riskScore}%</span>
        <h1 style="margin:16px 0 8px 0; font-size:24px;">Dangerous Website Intercepted</h1>
        <p style="color:#94a3b8; font-size:14px; line-height:1.5; margin:0 0 16px 0;">Zero-Day Phishing Interceptor detected structural URL anomalies indicative of a credential-theft attempt.</p>
        <div style="background:#0f172a; padding:16px; border-radius:8px; margin-bottom:24px;">
          <h4 style="margin:0 0 10px 0; font-size:13px; color:#cbd5e1;">Top-3 SHAP Explainability Reasons:</h4>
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