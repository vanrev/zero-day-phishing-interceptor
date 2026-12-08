const API_URL = "http://127.0.0.1:8000/predict";

async function sendWarningWithRetry(tabId, data, retries = 6) {
  for (let i = 0; i < retries; i++) {
    try {
      await chrome.tabs.sendMessage(tabId, {
        action: "SHOW_WARNING",
        payload: data
      });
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

    // Save latest verdict for the toolbar popup
    await chrome.storage.session.set({ [`tab_${tabId}`]: data });

    if (data.verdict === "phishing") {
      await sendWarningWithRetry(tabId, data);
    }
  } catch (e) {
    await chrome.storage.session.set({
      [`tab_${tabId}`]: { error: "Backend API unreachable on 127.0.0.1:8000" }
    });
  }
}

chrome.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId !== 0) return;
  inspectUrl(details.tabId, details.url);
});

chrome.webNavigation.onHistoryStateUpdated.addListener((details) => {
  if (details.frameId !== 0) return;
  inspectUrl(details.tabId, details.url);
});