import { interpGate, loadStage1Assets, scoreStage1 } from "./engine/stage1.js";

async function ensureOffscreen() {
  const existing = await chrome.offscreen.hasDocument();
  if (!existing) {
    await chrome.offscreen.createDocument({
      url: "offscreen.html",
      reasons: ["WORKERS"],
      justification: "Run quantized Char-CNN ONNX model locally via WebAssembly."
    });
  }
}

async function runStage2WithWatchdog(url, timeoutMs = 500) {
  await ensureOffscreen();
  return Promise.race([
    chrome.runtime.sendMessage({ target: "offscreen", action: "RUN_CHAR_CNN", url }),
    new Promise((resolve) => setTimeout(() => resolve({ ok: false, timeout: true }), timeoutMs))
  ]);
}

async function sendToTab(tabId, message, retries = 8) {
  for (let i = 0; i < retries; i++) {
    try {
      await chrome.tabs.sendMessage(tabId, message);
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 150));
    }
  }
}

async function inspectUrl(tabId, url) {
  if (!url || (!url.startsWith("http://") && !url.startsWith("https://"))) return;

  const t0 = performance.now();
  let result = await scoreStage1(url);

  // Stage 2: Escalate only Mondrian-uncertain (Amber) URLs to local WASM Char-CNN
  if (result.verdict === "suspicious") {
    const cnnRes = await runStage2WithWatchdog(url, 500);
    if (cnnRes?.ok && typeof cnnRes.prob === "number") {
      const { bundle } = await loadStage1Assets();
      const fused = interpGate(bundle.stage2_gate, [result.lgb_prob, result.ebm_prob, cnnRes.prob]);
      result = {
        ...result,
        verdict: fused.verdict,
        probability: Math.round(fused.prob * 10000) / 10000,
        calibrated_prob: Math.round(fused.prob * 10000) / 10000,
        char_cnn_prob: Math.round(cnnRes.prob * 10000) / 10000,
        latency_ms: Math.round((performance.now() - t0) * 10) / 10
      };
    }
  }

  await chrome.storage.session.set({ [`tab_${tabId}`]: result });

  if (result.verdict === "phishing") {
    await sendToTab(tabId, { action: "SHOW_WARNING", payload: result });
  } else if (result.verdict === "suspicious") {
    await sendToTab(tabId, { action: "SHOW_CAUTION", payload: result });
  }
}

chrome.runtime.onMessage.addListener((msg, sender) => {
  if (msg.action === "DOM_ESCALATION" && sender.tab && sender.tab.id != null) {
    chrome.storage.session.set({ [`tab_${sender.tab.id}`]: msg.payload });
  }
});

chrome.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId !== 0) return;
  inspectUrl(details.tabId, details.url);
});

chrome.webNavigation.onHistoryStateUpdated.addListener((details) => {
  if (details.frameId !== 0) return;
  inspectUrl(details.tabId, details.url);
});

// Pre-warm Stage-1 assets on service worker startup
loadStage1Assets();