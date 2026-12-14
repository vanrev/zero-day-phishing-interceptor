const API_URL = "https://zero-day-phishing-interceptor.onrender.com/predict";

async function sendWarningWithRetry(tabId, message, retries = 6) {
  for (let i = 0; i < retries; i++) {
    try {
      await chrome.tabs.sendMessage(tabId, message);
      return;
    } catch (err) {
      await new Promise((resolve) => setTimeout(resolve, 250));
    }
  }
}

async function inspectUrl(tabId, url) {
  if (!url || (!url.startsWith("http://") && !url.startsWith("https://"))) return;

  try {
    const res = await fetch(API_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url })
    });

    if (!res.ok) return;
    const data = await res.json();

    await chrome.storage.session.set({ [`tab_${tabId}`]: data });

    if (data.verdict === "phishing") {
      await sendWarningWithRetry(tabId, { action: "SHOW_WARNING", payload: data });
    } else if (data.verdict === "suspicious") {
      await sendWarningWithRetry(tabId, { action: "SHOW_CAUTION", payload: data });
    }
  } catch (e) {
    await chrome.storage.session.set({
      [`tab_${tabId}`]: {
        error: "Inference server is waking up or unreachable. Reload in 30 seconds."
      }
    });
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