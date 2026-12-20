"""Train a small CNN that tells LIVE fingerprints from FAKE ones (presentation attack detection).

Folder layout (LivDet style, folder names are not case sensitive):
    data/train/live/...   data/train/fake/...      (sub-folders such as one per fake material are fine)
    data/test/live/...    data/test/fake/...

Run on Google Colab (GPU) or any PC with PyTorch:
    python train_liveness.py --data data --epochs 20

Outputs (copy both files to backend/models/):
    liveness.onnx   the trained model
    liveness.json   decision threshold and the measured APCER / BPCER / ACER

Metric names follow the LivDet competitions:
    APCER = share of FAKE fingers wrongly accepted as live   (security risk)
    BPCER = share of LIVE fingers wrongly rejected as fake   (inconvenience)
    ACER  = (APCER + BPCER) / 2
Label convention everywhere: 1 = live, 0 = fake.
"""
import argparse
import json
import random
from datetime import datetime
from pathlib import Path

import numpy as np
from PIL import Image

IMG_SIZE = 128                      # must match backend/liveness_service.py
EXTS = {".png", ".jpg", ".jpeg", ".bmp", ".tif", ".tiff"}
LIVE_NAMES, FAKE_NAMES = {"live", "real"}, {"fake", "spoof"}


# ---------------------------------------------------------------- data
def load_items(root: Path, split: str):
    """Returns [(image_path, label)] for one split, deciding the label from the folder names."""
    items = []
    for split_dir in sorted(d for d in root.iterdir() if d.is_dir() and d.name.lower().startswith(split)):
        for p in sorted(split_dir.rglob("*")):
            if p.suffix.lower() not in EXTS:
                continue
            parents = [x.lower() for x in p.relative_to(split_dir).parts[:-1]]
            if any(x in LIVE_NAMES for x in parents):
                items.append((p, 1))
            elif any(x in FAKE_NAMES for x in parents):
                items.append((p, 0))
    return items


def split_train_val(items, val_fraction=0.2, seed=42):
    rng = random.Random(seed)
    train, val = [], []
    for label in (0, 1):
        group = [it for it in items if it[1] == label]
        rng.shuffle(group)
        cut = max(1, int(len(group) * val_fraction)) if len(group) > 1 else 0
        val += group[:cut]
        train += group[cut:]
    return train, val


def preprocess_array(img: Image.Image) -> np.ndarray:
    """Same preprocessing as the backend: grayscale, 128x128, scaled to [-1, 1]."""
    img = img.convert("L").resize((IMG_SIZE, IMG_SIZE), Image.BILINEAR)
    return (np.asarray(img, dtype=np.float32) / 255.0 - 0.5) / 0.5


def augment(img: Image.Image) -> Image.Image:
    """Small random crop, rotation, brightness and contrast changes (training only)."""
    img = img.convert("L")
    w, h = img.size
    s = random.uniform(0.85, 1.0)
    cw, ch = max(8, int(w * s)), max(8, int(h * s))
    x0, y0 = random.randint(0, w - cw), random.randint(0, h - ch)
    img = img.crop((x0, y0, x0 + cw, y0 + ch)).rotate(random.uniform(-15, 15), resample=Image.BILINEAR, fillcolor=255)
    arr = np.asarray(img, dtype=np.float32)
    arr = (arr - 128.0) * random.uniform(0.8, 1.2) + 128.0 + random.uniform(-20, 20)
    return Image.fromarray(np.clip(arr, 0, 255).astype(np.uint8))


# ---------------------------------------------------------------- metrics (pure numpy)
def apcer_bpcer(scores, labels, threshold):
    scores, labels = np.asarray(scores, dtype=float), np.asarray(labels)
    fake, live = scores[labels == 0], scores[labels == 1]
    apcer = float(np.mean(fake >= threshold)) if fake.size else float("nan")
    bpcer = float(np.mean(live < threshold)) if live.size else float("nan")
    return apcer, bpcer


def metrics_at(scores, labels, threshold):
    a, b = apcer_bpcer(scores, labels, threshold)
    return {"threshold": round(float(threshold), 4), "APCER": round(a, 4), "BPCER": round(b, 4), "ACER": round((a + b) / 2, 4)}


def eer_threshold(scores, labels):
    """Threshold where APCER and BPCER are closest (equal error rate point). Choose it on VALIDATION data."""
    scores = np.asarray(scores, dtype=float)
    best_gap, best_thr = None, 0.5
    for thr in np.unique(np.concatenate([scores, [0.0, 0.5, 1.0]])):
        a, b = apcer_bpcer(scores, labels, thr)
        if np.isnan(a) or np.isnan(b):
            continue
        gap = abs(a - b)
        if best_gap is None or gap < best_gap:
            best_gap, best_thr = gap, float(thr)
    return best_thr


# ---------------------------------------------------------------- training
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data", help="folder that contains train/ and test/")
    ap.add_argument("--epochs", type=int, default=20)
    ap.add_argument("--batch", type=int, default=64)
    ap.add_argument("--lr", type=float, default=1e-3)
    ap.add_argument("--limit", type=int, default=0, help="use at most N images per class (quick smoke test)")
    ap.add_argument("--out", default=".", help="where to write liveness.onnx and liveness.json")
    args = ap.parse_args()

    import torch
    import torch.nn as nn
    from torch.utils.data import DataLoader, Dataset

    random.seed(42); np.random.seed(42); torch.manual_seed(42)
    root = Path(args.data)
    train_all, test_items = load_items(root, "train"), load_items(root, "test")
    if not train_all or not test_items:
        raise SystemExit(f"No images found. Expected {root}/train/live, {root}/train/fake, {root}/test/live, {root}/test/fake")
    if args.limit:
        def cap(items):
            out = []
            for label in (0, 1):
                out += [it for it in items if it[1] == label][:args.limit]
            return out
        train_all, test_items = cap(train_all), cap(test_items)
    train_items, val_items = split_train_val(train_all)
    count = lambda items, l: sum(1 for it in items if it[1] == l)
    print(f"train: {count(train_items,1)} live / {count(train_items,0)} fake | "
          f"val: {count(val_items,1)} live / {count(val_items,0)} fake | "
          f"test: {count(test_items,1)} live / {count(test_items,0)} fake")

    class FingerDataset(Dataset):
        def __init__(self, items, train):
            self.items, self.train = items, train
        def __len__(self):
            return len(self.items)
        def __getitem__(self, i):
            path, label = self.items[i]
            img = Image.open(path)
            if self.train:
                img = augment(img)
            return torch.from_numpy(preprocess_array(img))[None], label

    class SmallCNN(nn.Module):
        def __init__(self):
            super().__init__()
            def block(i, o):
                return nn.Sequential(nn.Conv2d(i, o, 3, padding=1, bias=False), nn.BatchNorm2d(o), nn.ReLU(inplace=True), nn.MaxPool2d(2))
            self.features = nn.Sequential(block(1, 16), block(16, 32), block(32, 64), block(64, 128))
            self.head = nn.Sequential(nn.AdaptiveAvgPool2d(1), nn.Flatten(), nn.Dropout(0.3), nn.Linear(128, 2))
        def forward(self, x):
            return self.head(self.features(x))      # logits [fake, live]

    device = "cuda" if torch.cuda.is_available() else "cpu"
    workers = 2 if device == "cuda" else 0
    mk = lambda items, train: DataLoader(FingerDataset(items, train), batch_size=args.batch, shuffle=train, num_workers=workers)
    train_loader, val_loader, test_loader = mk(train_items, True), mk(val_items, False), mk(test_items, False)

    model = SmallCNN().to(device)
    n_live, n_fake = max(1, count(train_items, 1)), max(1, count(train_items, 0))
    class_w = torch.tensor([(n_live + n_fake) / (2 * n_fake), (n_live + n_fake) / (2 * n_live)], dtype=torch.float32).to(device)
    loss_fn = nn.CrossEntropyLoss(weight=class_w)
    opt = torch.optim.Adam(model.parameters(), lr=args.lr, weight_decay=1e-4)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=max(1, args.epochs))

    def evaluate(loader):
        model.eval()
        scores, labels, total, n = [], [], 0.0, 0
        with torch.no_grad():
            for x, y in loader:
                x, y = x.to(device), y.to(device)
                logits = model(x)
                total += loss_fn(logits, y).item() * len(y); n += len(y)
                scores += torch.softmax(logits, dim=1)[:, 1].cpu().tolist()
                labels += y.cpu().tolist()
        return total / max(1, n), np.array(scores), np.array(labels)

    best_loss, best_state = float("inf"), None
    for epoch in range(1, args.epochs + 1):
        model.train()
        running, seen = 0.0, 0
        for x, y in train_loader:
            x, y = x.to(device), y.to(device)
            opt.zero_grad()
            loss = loss_fn(model(x), y)
            loss.backward()
            opt.step()
            running += loss.item() * len(y); seen += len(y)
        sched.step()
        val_loss, val_scores, val_labels = evaluate(val_loader)
        m = metrics_at(val_scores, val_labels, 0.5)
        print(f"epoch {epoch:2d}/{args.epochs}  train loss {running/max(1,seen):.4f}  val loss {val_loss:.4f}  "
              f"val APCER {m['APCER']:.3f}  BPCER {m['BPCER']:.3f}")
        if val_loss < best_loss:
            best_loss = val_loss
            best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}

    model.load_state_dict(best_state)
    _, val_scores, val_labels = evaluate(val_loader)
    threshold = eer_threshold(val_scores, val_labels)          # chosen on validation data, never on test data
    _, test_scores, test_labels = evaluate(test_loader)
    report = {
        "threshold": round(threshold, 4), "img_size": IMG_SIZE, "classes": {"0": "fake", "1": "live"},
        "validation_at_threshold": metrics_at(val_scores, val_labels, threshold),
        "test_at_threshold": metrics_at(test_scores, test_labels, threshold),
        "test_at_0.5": metrics_at(test_scores, test_labels, 0.5),
        "samples": {"train": len(train_items), "val": len(val_items), "test": len(test_items)},
        "trained_at": datetime.now().isoformat(timespec="seconds"),
    }
    print("\nTEST RESULTS (threshold chosen on validation data):")
    print(json.dumps(report["test_at_threshold"], indent=2))

    out = Path(args.out); out.mkdir(parents=True, exist_ok=True)
    model.eval().cpu()
    dummy = torch.zeros(1, 1, IMG_SIZE, IMG_SIZE)
    onnx_path = out / "liveness.onnx"
    kwargs = dict(input_names=["input"], output_names=["logits"], dynamic_axes={"input": {0: "batch"}, "logits": {0: "batch"}}, opset_version=17)
    try:
        torch.onnx.export(model, dummy, str(onnx_path), dynamo=False, **kwargs)   # newer PyTorch
    except TypeError:
        torch.onnx.export(model, dummy, str(onnx_path), **kwargs)                 # older PyTorch
    (out / "liveness.json").write_text(json.dumps(report, indent=2))

    try:                                                          # sanity check: ONNX must match PyTorch
        import onnxruntime as ort
        sess = ort.InferenceSession(str(onnx_path), providers=["CPUExecutionProvider"])
        x = torch.from_numpy(preprocess_array(Image.open(test_items[0][0])))[None, None]
        diff = float(np.abs(sess.run(None, {"input": x.numpy()})[0] - model(x).detach().numpy()).max())
        print(f"ONNX check: max difference to PyTorch = {diff:.6f}")
    except ImportError:
        print("onnxruntime not installed here, skipped the ONNX check (pip install onnxruntime)")
    print(f"\nSaved {onnx_path} and {out / 'liveness.json'}. Copy both into backend/models/")


if __name__ == "__main__":
    main()