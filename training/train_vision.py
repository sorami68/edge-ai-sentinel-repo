"""Train the inspection AI (defect classifier) in PyTorch anywhere, deploy INT8 on Intel AMX.

  python -m training.train_vision --out models                     # synthetic parts, CPU
  python -m training.train_vision --device cuda --epochs 30        # on a GPU box
  python -m training.train_vision --data /data/line3 --epochs 30   # your images: <root>/<class>/*.png
Outputs: models/vision.onnx, vision.xml (OpenVINO IR), vision_int8.xml (NNCF PTQ), vision_card.json
Then: python -m training.bench_amx --vision   to compare FP32 / BF16 / INT8 latency on the target CPU.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from apps.camera.synth import CLASSES, SIZE, dataset  # noqa: E402


def load_folder(root: Path):
    import cv2
    X, y = [], []
    for k, c in enumerate(CLASSES):
        for p in sorted((root / c).glob("*")):
            g = cv2.imread(str(p), cv2.IMREAD_GRAYSCALE)
            if g is not None:
                X.append(cv2.resize(g, (SIZE, SIZE)))
                y.append(k)
    return np.stack(X), np.array(y, np.int64)


def build_net():
    from torch import nn
    def blk(i, o):
        return nn.Sequential(nn.Conv2d(i, o, 3, padding=1, bias=False), nn.BatchNorm2d(o), nn.ReLU(inplace=True),
                             nn.Conv2d(o, o, 3, padding=1, bias=False), nn.BatchNorm2d(o), nn.ReLU(inplace=True),
                             nn.MaxPool2d(2))
    return nn.Sequential(blk(1, 16), blk(16, 32), blk(32, 64), blk(64, 96),
                         nn.AdaptiveAvgPool2d(1), nn.Flatten(), nn.Dropout(0.2), nn.Linear(96, len(CLASSES)))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "models"))
    ap.add_argument("--data", default=None)
    ap.add_argument("--n", type=int, default=8000)
    ap.add_argument("--epochs", type=int, default=12)
    ap.add_argument("--device", default="cpu")
    ap.add_argument("--quick", action="store_true")
    a = ap.parse_args(argv)
    if a.quick:
        a.n, a.epochs = 2400, 4
    import torch
    from torch import nn

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    if a.data:
        X, y = load_folder(Path(a.data))
    else:
        X, y = dataset(a.n, seed=1)
    Xv, yv = dataset(1000, seed=99)
    norm = lambda Z: torch.tensor(Z.astype(np.float32) / 255.0 - 0.5).unsqueeze(1)  # noqa: E731
    dev = torch.device(a.device)
    net = build_net().to(dev)
    opt = torch.optim.AdamW(net.parameters(), lr=2e-3, weight_decay=1e-4)
    sched = torch.optim.lr_scheduler.OneCycleLR(opt, 3e-3, total_steps=a.epochs * ((len(X) + 63) // 64))
    Xt, yt = norm(X), torch.tensor(y)
    t0 = time.time()
    for ep in range(a.epochs):
        net.train()
        perm = torch.randperm(len(Xt))
        for i in range(0, len(Xt), 64):
            idx = perm[i:i + 64]
            xb, yb = Xt[idx].to(dev), yt[idx].to(dev)
            if torch.rand(1).item() < 0.5:
                xb = torch.flip(xb, dims=[3])
            with torch.autocast(device_type=dev.type, dtype=torch.bfloat16, enabled=dev.type in ("cpu", "cuda")):
                loss = nn.functional.cross_entropy(net(xb).float(), yb)
            opt.zero_grad()
            loss.backward()
            opt.step()
            sched.step()
        net.eval()
        with torch.no_grad():
            acc = (net(norm(Xv).to(dev)).argmax(1).cpu().numpy() == yv).mean()
        print(f"[vision] epoch {ep} loss {loss.item():.3f} val_acc {acc:.3f}")
    net = net.cpu().eval()
    onnx = out / "vision.onnx"
    x = torch.zeros(1, 1, SIZE, SIZE)
    try:
        torch.onnx.export(net, x, str(onnx), input_names=["image"], output_names=["logits"],
                          dynamic_axes={"image": {0: "n"}, "logits": {0: "n"}}, opset_version=17, dynamo=False)
    except TypeError:
        torch.onnx.export(net, x, str(onnx), input_names=["image"], output_names=["logits"],
                          dynamic_axes={"image": {0: "n"}, "logits": {0: "n"}}, opset_version=17)
    card = {"classes": CLASSES, "val_acc": float(acc), "train_s": round(time.time() - t0, 1), "device": a.device,
            "artefacts": ["vision.onnx"]}
    try:
        import openvino as ov
        m = ov.convert_model(str(onnx))
        ov.save_model(m, str(out / "vision.xml"), compress_to_fp16=False)
        card["artefacts"].append("vision.xml")
        import nncf
        calib = nncf.Dataset([norm(Xv[i:i + 1]).numpy() for i in range(300)])
        q = nncf.quantize(m, calib, subset_size=300)
        ov.save_model(q, str(out / "vision_int8.xml"))
        card["artefacts"].append("vision_int8.xml")
        cm = ov.Core().compile_model(q, "CPU")
        pred = np.concatenate([np.asarray(cm(norm(Xv[i:i + 100]).numpy())[0]).argmax(1) for i in range(0, 1000, 100)])
        card["val_acc_int8"] = float((pred == yv).mean())
    except Exception as e:
        print(f"[vision] OpenVINO/NNCF export skipped: {e}")
    (out / "vision_card.json").write_text(json.dumps(card, indent=2))
    print(f"[vision] {json.dumps(card)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
