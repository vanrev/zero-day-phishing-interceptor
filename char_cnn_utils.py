import re
from urllib.parse import unquote, urlparse
import numpy as np
import onnxruntime as ort

MAX_LEN = 256
# 0=PAD, 1=UNK, 2..96=ASCII 32..126, 97=NON_ASCII
VOCAB_SIZE = 98


def _recursive_unquote(text: str, max_depth: int = 3) -> str:
    curr = text
    for _ in range(max_depth):
        nxt = unquote(curr)
        if nxt == curr:
            break
        curr = nxt
    return curr


def canonicalize_for_cnn(url: str) -> str:
    """CANON + recursive decode for raw-character sequence modeling."""
    raw = str(url).strip()
    target = raw if re.match(r"^https?://", raw, re.IGNORECASE) else "http://" + raw
    try:
        parsed = urlparse(target)
        host = (parsed.hostname or "").lower().rstrip(".")
        if host.startswith("www."):
            host = host[4:]
        path = _recursive_unquote(parsed.path or "/")
        query = _recursive_unquote(parsed.query or "")
        return f"{host}{path}" + (f"?{query}" if query else "")
    except ValueError:
        return raw.lower()


def encode_url(url: str) -> np.ndarray:
    text = canonicalize_for_cnn(url)[:MAX_LEN]
    arr = np.zeros(MAX_LEN, dtype=np.int64)
    for i, ch in enumerate(text):
        code = ord(ch)
        if 32 <= code <= 126:
            arr[i] = code - 30  # 2..96
        elif code > 126:
            arr[i] = 97
        else:
            arr[i] = 1
    return arr


def encode_batch(urls) -> np.ndarray:
    out = np.zeros((len(urls), MAX_LEN), dtype=np.int64)
    for row_idx, u in enumerate(urls):
        text = canonicalize_for_cnn(u)[:MAX_LEN]
        for i, ch in enumerate(text):
            code = ord(ch)
            if 32 <= code <= 126:
                out[row_idx, i] = code - 30
            elif code > 126:
                out[row_idx, i] = 97
            else:
                out[row_idx, i] = 1
    return out


class CharCNNOnnxRunner:
    """Memory-lean single-threaded ONNX Runtime runner for 512 MB Render CPU."""

    def __init__(self, model_path: str = "char_cnn_int8.onnx"):
        opts = ort.SessionOptions()
        opts.intra_op_num_threads = 1
        opts.inter_op_num_threads = 1
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        self.session = ort.InferenceSession(
            model_path, sess_options=opts, providers=["CPUExecutionProvider"]
        )
        self.input_name = self.session.get_inputs()[0].name

    def predict_proba(self, urls, batch_size: int = 1024) -> np.ndarray:
        probs = np.empty(len(urls), dtype=np.float32)
        for start in range(0, len(urls), batch_size):
            batch_tokens = encode_batch(urls[start : start + batch_size])
            logits = self.session.run(["logit"], {self.input_name: batch_tokens})[0].reshape(-1)
            probs[start : start + len(logits)] = 1.0 / (1.0 + np.exp(-np.clip(logits, -30.0, 30.0)))
        return probs

    def predict_one_with_spans(
        self, raw_url: str, max_spans: int = 3
    ) -> tuple[float, list[dict]]:
        canon = canonicalize_for_cnn(raw_url)[:MAX_LEN]
        tokens = encode_url(raw_url)[None, :]
        logit_arr, cam_arr = self.session.run(
            ["logit", "char_salience"], {self.input_name: tokens}
        )
        logit = float(logit_arr.reshape(-1)[0])
        prob = float(1.0 / (1.0 + np.exp(-np.clip(logit, -30.0, 30.0))))

        sal = cam_arr[0, : len(canon)]
        spans: list[dict] = []
        if len(sal) < 4 or float(sal.max()) <= 0.0:
            return prob, spans

        # Normalize CAM scores to [0, 1] and extract contiguous high-salience substrings
        sal_norm = sal / (float(sal.max()) + 1e-8)
        thresh = max(0.55, float(np.percentile(sal_norm, 85)))
        active = sal_norm >= thresh

        raw_lower = raw_url.lower()
        segments = []
        i = 0
        while i < len(active):
            if active[i]:
                j = i
                while j < len(active) and active[j]:
                    j += 1
                if j - i >= 3:
                    weight = float(sal_norm[i:j].mean())
                    segments.append((i, j, weight))
                i = j
            else:
                i += 1

        segments.sort(key=lambda x: x[2], reverse=True)
        for s, e, w in segments[:max_spans]:
            substr = canon[s:e].strip()
            if len(substr) < 3:
                continue
            pos = raw_lower.find(substr)
            if pos != -1:
                spans.append({
                    "start": pos,
                    "end": pos + len(substr),
                    "tag": f"Char-CNN neural anomaly (score {w:.2f})",
                    "severity": "neural",
                    "weight": round(w, 3),
                })

        return prob, spans