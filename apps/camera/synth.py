"""Synthetic industrial parts for the inspection AI (no dataset download needed).

A machined disc on a conveyor, 96x96 grayscale, with four classes:
  0 ok · 1 scratch · 2 hole · 3 stain
Used by the camera simulator (live frames) and by training/train_vision.py (dataset).
Swap in real data (e.g. MVTec AD, your own line captures) with train_vision.py --data <ImageFolder>.
"""
from __future__ import annotations

import numpy as np

CLASSES = ["ok", "scratch", "hole", "stain"]
SIZE = 96


def _disc(rng: np.random.Generator) -> np.ndarray:
    y, x = np.mgrid[0:SIZE, 0:SIZE].astype(np.float32)
    cx, cy = SIZE / 2 + rng.normal(0, 2), SIZE / 2 + rng.normal(0, 2)
    r = rng.uniform(30, 36)
    d = np.sqrt((x - cx) ** 2 + (y - cy) ** 2)
    bg = rng.uniform(25, 45)
    metal = rng.uniform(140, 180) + 20 * np.cos(np.arctan2(y - cy, x - cx) * 2 + rng.uniform(0, 6.28))
    img = np.where(d < r, metal, bg)
    img = np.where(np.abs(d - r * 0.35) < 1.2, img - 40, img)   # machined groove
    light = 1 + 0.15 * (x - SIZE / 2) / SIZE * rng.normal(1, 0.3)
    return img * light, (cx, cy, r)


def make_part(label: int, rng: np.random.Generator) -> np.ndarray:
    img, (cx, cy, r) = _disc(rng)
    y, x = np.mgrid[0:SIZE, 0:SIZE].astype(np.float32)
    if label == 1:      # scratch: thin bright/dark line segment across the disc
        a = rng.uniform(0, np.pi)
        x0, y0 = cx + rng.normal(0, 8), cy + rng.normal(0, 8)
        L = rng.uniform(12, 26)
        t = np.clip(((x - x0) * np.cos(a) + (y - y0) * np.sin(a)) / L, -1, 1)
        px, py = x0 + t * L * np.cos(a), y0 + t * L * np.sin(a)
        dist = np.sqrt((x - px) ** 2 + (y - py) ** 2)
        img = np.where(dist < rng.uniform(0.7, 1.4), img + rng.choice([-70, 70]), img)
    elif label == 2:    # hole: small dark circle inside the disc
        ang, rad = rng.uniform(0, 6.28), rng.uniform(0.45, 0.8) * r
        hx, hy = cx + rad * np.cos(ang), cy + rad * np.sin(ang)
        img = np.where(np.sqrt((x - hx) ** 2 + (y - hy) ** 2) < rng.uniform(2.0, 3.5), 20, img)
    elif label == 3:    # stain: soft dark blob
        sx, sy = cx + rng.normal(0, 10), cy + rng.normal(0, 10)
        s = rng.uniform(3, 6)
        img = img - rng.uniform(35, 60) * np.exp(-((x - sx) ** 2 + (y - sy) ** 2) / (2 * s * s))
    img = img + rng.normal(0, rng.uniform(3, 8), img.shape)
    return np.clip(img, 0, 255).astype(np.uint8)


def dataset(n: int, seed: int = 0, p_ok: float = 0.55) -> tuple[np.ndarray, np.ndarray]:
    rng = np.random.default_rng(seed)
    labels = np.where(rng.random(n) < p_ok, 0, rng.integers(1, 4, n))
    X = np.stack([make_part(int(lbl), rng) for lbl in labels])
    return X, labels.astype(np.int64)
