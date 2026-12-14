import argparse
import time
from pathlib import Path
import numpy as np
import onnxruntime as ort
from onnxruntime.quantization import QuantType, quantize_dynamic
import pandas as pd
from sklearn.metrics import average_precision_score, roc_auc_score
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset

from char_cnn_utils import MAX_LEN, VOCAB_SIZE, encode_batch

DATA_DIR = Path("data/processed")


class DualOutputCharCNN(nn.Module):
    """Multi-Kernel 1D Char-CNN emitting (logit, per-char CAM salience)."""

    def __init__(self, vocab_size: int = VOCAB_SIZE, embed_dim: int = 32, channels: int = 64):
        super().__init__()
        self.embedding = nn.Embedding(vocab_size, embed_dim, padding_idx=0)
        self.conv3 = nn.Conv1d(embed_dim, channels, kernel_size=3, padding=1)
        self.conv5 = nn.Conv1d(embed_dim, channels, kernel_size=5, padding=2)
        self.conv7 = nn.Conv1d(embed_dim, channels, kernel_size=7, padding=3)
        self.bn = nn.BatchNorm1d(channels * 3)
        self.proj = nn.Conv1d(channels * 3, channels, kernel_size=1)
        self.bn_proj = nn.BatchNorm1d(channels)
        self.dropout = nn.Dropout(0.3)
        # GlobalMax + GlobalAvg over `channels` -> 2 * channels
        self.fc = nn.Linear(channels * 2, 1)

    def forward(self, x: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor]:
        # x: (B, L)
        mask = (x != 0).unsqueeze(1).to(dtype=torch.float32)  # (B, 1, L)
        emb = self.embedding(x).transpose(1, 2)               # (B, E, L)

        h = torch.cat([self.conv3(emb), self.conv5(emb), self.conv7(emb)], dim=1)
        h = torch.relu(self.bn(h))
        feat = torch.relu(self.bn_proj(self.proj(h))) * mask  # (B, C, L)

        max_pool = feat.max(dim=2).values
        denom = mask.sum(dim=2).clamp(min=1.0)
        avg_pool = feat.sum(dim=2) / denom

        pooled = self.dropout(torch.cat([max_pool, avg_pool], dim=1))
        logit = self.fc(pooled).squeeze(1)

        # Exact positive Class Activation Map (CAM) across sequence positions
        c = feat.shape[1]
        w_pos = (self.fc.weight[0, :c] + self.fc.weight[0, c:]).view(1, c, 1)
        cam = torch.relu((feat * w_pos).sum(dim=1)) * mask.squeeze(1)  # (B, L)
        return logit, cam


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--full", action="store_true", help="Train on all train rows even on CPU")
    parser.add_argument("--epochs", type=int, default=0)
    parser.add_argument("--batch-size", type=int, default=512)
    args = parser.parse_args()

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    epochs = args.epochs if args.epochs > 0 else (6 if device.type == "cuda" else 4)
    print(f"Training DualOutputCharCNN on {device} for {epochs} epochs...", flush=True)

    train_df = pd.read_parquet(DATA_DIR / "train.parquet")[["url", "label"]]
    val_df = pd.read_parquet(DATA_DIR / "val.parquet")[["url", "label"]]

    if device.type == "cpu" and not args.full and len(train_df) > 150_000:
        # Stratified sample to keep local CPU training fast (~6-8 min)
        phish = train_df[train_df["label"] == 1]
        legit = train_df[train_df["label"] == 0]
        n_phish = min(len(phish), 60_000)
        n_legit = min(len(legit), 90_000)
        train_df = pd.concat([
            phish.sample(n_phish, random_state=42),
            legit.sample(n_legit, random_state=42),
        ]).sample(frac=1.0, random_state=42).reset_index(drop=True)
        print(f"  CPU fast mode: using {len(train_df):,} stratified URLs (pass --full for all rows)", flush=True)

    t0 = time.time()
    X_tr = encode_batch(train_df["url"].tolist())
    y_tr = train_df["label"].to_numpy(dtype=np.float32)
    X_va = encode_batch(val_df["url"].tolist())
    y_va = val_df["label"].to_numpy(dtype=np.float32)
    print(f"  Tokenized train={len(X_tr):,}, val={len(X_va):,} in {time.time() - t0:.1f}s", flush=True)

    tr_loader = DataLoader(
        TensorDataset(torch.from_numpy(X_tr), torch.from_numpy(y_tr)),
        batch_size=args.batch_size,
        shuffle=True,
        num_workers=0,  # Windows-safe
    )
    va_loader = DataLoader(
        TensorDataset(torch.from_numpy(X_va), torch.from_numpy(y_va)),
        batch_size=1024,
        shuffle=False,
        num_workers=0,
    )

    pos_weight = torch.tensor([(y_tr == 0).sum() / max((y_tr == 1).sum(), 1)], dtype=torch.float32, device=device)
    model = DualOutputCharCNN().to(device)
    criterion = nn.BCEWithLogitsLoss(pos_weight=pos_weight)
    optimizer = torch.optim.AdamW(model.parameters(), lr=2e-3, weight_decay=1e-4)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=epochs)

    best_auc = 0.0
    best_state = None

    for epoch in range(1, epochs + 1):
        te = time.time()
        model.train()
        total_loss = 0.0
        for bx, by in tr_loader:
            bx, by = bx.to(device), by.to(device)
            optimizer.zero_grad()
            logits, _ = model(bx)
            loss = criterion(logits, by)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 2.0)
            optimizer.step()
            total_loss += loss.item() * len(bx)
        scheduler.step()

        model.eval()
        val_probs = []
        with torch.no_grad():
            for bx, _ in va_loader:
                logits, _ = model(bx.to(device))
                val_probs.append(torch.sigmoid(logits).cpu().numpy())
        val_probs = np.concatenate(val_probs)
        auc = roc_auc_score(y_va, val_probs)
        ap = average_precision_score(y_va, val_probs)
        print(
            f"  Epoch {epoch}/{epochs} | loss={total_loss/len(X_tr):.4f} | "
            f"val ROC-AUC={auc:.4f} | val PR-AUC={ap:.4f} ({time.time() - te:.1f}s)",
            flush=True,
        )
        if auc > best_auc:
            best_auc = auc
            best_state = {k: v.cpu().clone() for k, v in model.state_dict().items()}

    model.load_state_dict(best_state)
    model.cpu().eval()

    fp32_path = "char_cnn_fp32.onnx"
    int8_path = "char_cnn_int8.onnx"
    dummy = torch.randint(1, VOCAB_SIZE, (2, MAX_LEN), dtype=torch.int64)

    export_kwargs = dict(
        input_names=["input_ids"],
        output_names=["logit", "char_salience"],
        dynamic_axes={
            "input_ids": {0: "batch"},
            "logit": {0: "batch"},
            "char_salience": {0: "batch"},
        },
        opset_version=17,
    )
    try:
        torch.onnx.export(model, (dummy,), fp32_path, dynamo=False, **export_kwargs)
    except TypeError:
        torch.onnx.export(model, (dummy,), fp32_path, **export_kwargs)

    # Quantize linear/matmul ops cleanly for CPU inference; fall back to FP32 if needed
    try:
        quantize_dynamic(
            model_input=fp32_path,
            model_output=int8_path,
            weight_type=QuantType.QUInt8,
            op_types_to_quantize=["MatMul", "Gemm"],
        )
        sess = ort.InferenceSession(int8_path, providers=["CPUExecutionProvider"])
        ort_out = sess.run(["logit", "char_salience"], {"input_ids": dummy.numpy()})
        with torch.no_grad():
            pt_logit, _ = model(dummy)
        diff = float(np.max(np.abs(ort_out[0] - pt_logit.numpy())))
        print(f"Exported {int8_path} ({Path(int8_path).stat().st_size / 1024:.1f} KB), max logit diff={diff:.5f}")
    except Exception as exc:
        print(f"Dynamic quantization fallback ({exc}); copying FP32 graph to {int8_path}")
        Path(int8_path).write_bytes(Path(fp32_path).read_bytes())

    print(f"Done! Best Val ROC-AUC: {best_auc:.4f}")


if __name__ == "__main__":
    main()