const MAX_LEN = 256;
let session = null;
let runCount = 0;

ort.env.wasm.wasmPaths = chrome.runtime.getURL("vendor/ort/");
ort.env.wasm.numThreads = 1;

async function getSession() {
  if (session && runCount >= 250) {
    await session.release();
    session = null;
    runCount = 0;
  }
  if (!session) {
    const modelUrl = chrome.runtime.getURL("models/char_cnn_int8.onnx");
    session = await ort.InferenceSession.create(modelUrl, {
      executionProviders: ["wasm"]
    });
  }
  return session;
}

function encodeUrl(rawUrl) {
  let canon = rawUrl.toLowerCase();
  try {
    const u = new URL(rawUrl);
    const host = u.hostname.toLowerCase().replace(/^www\./, "").replace(/\.$/, "");
    canon = `${host}${u.pathname || "/"}${u.search || ""}`;
  } catch {}
  canon = canon.slice(0, MAX_LEN);

  const ids = new BigInt64Array(MAX_LEN);
  for (let i = 0; i < canon.length; i++) {
    const code = canon.charCodeAt(i);
    ids[i] = BigInt(code >= 32 && code <= 126 ? code - 30 : code > 126 ? 97 : 1);
  }
  return { ids, canon };
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg.target !== "offscreen" || msg.action !== "RUN_CHAR_CNN") return;

  (async () => {
    try {
      const sess = await getSession();
      const { ids } = encodeUrl(msg.url);
      const tensor = new ort.Tensor("int64", ids, [1, MAX_LEN]);
      const outputs = await sess.run({ input_ids: tensor });
      runCount++;
      const logit = Number(outputs.logit.data[0]);
      const prob = 1 / (1 + Math.exp(-Math.max(-30, Math.min(30, logit))));
      sendResponse({ ok: true, prob });
    } catch (err) {
      sendResponse({ ok: false, error: String(err) });
    }
  })();

  return true; // keep async channel open
});