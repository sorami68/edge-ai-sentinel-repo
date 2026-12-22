# Training: anywhere with PyTorch, inference on AMX (no GPU)

Rule of the add-on: **train wherever you have compute; serve on the edge Xeon's AMX**. Every model leaves
training as ONNX → OpenVINO IR → INT8 (NNCF) with a model card and a signed manifest; the Sentinel refuses
models whose digests do not match the manifest (→ MONITOR).

| Model | Script | Train on | Edge runtime |
|---|---|---|---|
| 5G user-plane AE (Tier A) | `training/train_tier_a.py` | CPU in ~1 min (`--device cuda/xpu/mps` works) | OpenVINO BF16/INT8 → ORT → NumPy |
| Robot-telemetry AE (Tier A) | same | same | same |
| Inspection CNN (vision) | `training/train_vision.py` | CPU (BF16 autocast uses AMX) or GPU | OpenVINO INT8 |
| Tier B narrator LLM (7–8B) | `training/llm/*` (LoRA) | GPU recommended; CPU possible for small bases | OVMS INT8/INT4 or llama.cpp Q8_0 |
| Robot skill policy | `training/lerobot/*` (LeRobot ACT / Diffusion) | GPU (hours) or CPU smoke run | PyTorch BF16 on AMX |

## Tier A

```bash
python -m training.train_tier_a --quick                     # simulator data, 4 seeds × 400 s, torch if present
python -m training.train_tier_a --device cuda --epochs 80   # same, on a GPU box; copy models/ to the edge
python -m training.train_tier_a --backend numpy             # no torch at all (PCA model, 1 s)
python -m training.train_tier_a --data var/windows.jsonl    # live baseline recorded with `sentinel record`
python -m training.bench_amx                                # p50/p99 per runtime, writes var/bench.json
```

Outputs `models/{upf,robot}.{npz,onnx,xml}`, `*_int8.xml`, `model_card.json` (held-out FPR, attack detection),
`manifest.json` (+ HMAC). Thresholds are per class (camera vs robot) at the 99.9th percentile of benign error.

## Vision

```bash
python -m training.train_vision --quick         # synthetic parts (ok/scratch/hole/stain), 96×96
python -m training.train_vision --data <dir>    # your images: <dir>/<class>/*.png
```

Measured on the build laptop (no AMX): quick run val acc 0.886 fp32 / 0.845 INT8; full run (12 epochs, 8k images)
is more accurate. Replace the synthetic set with real line images before trusting accuracy.

## Tier B LLM (LoRA, then CPU serving)

```bash
python -m training.llm.make_dataset --n 3000                       # SFT pairs from the simulator incidents
python -m training.llm.finetune_lora --base Qwen/Qwen2.5-7B-Instruct --device cuda   # or meta-llama/Llama-3.1-8B-Instruct
MODEL=var/llm/merged ./training/llm/export.sh openvino-int8        # → OVMS ; gguf-q8 → llama.cpp
python -m training.llm.eval_tierb --endpoint http://127.0.0.1:8000/v3   # JSON validity, never-list violations, injection
```

The gate does not trust the LLM: outputs are schema-checked and only person-only proposals are accepted from it.
`eval_tierb` must show 0 never-list violations before you enable an LLM.

## LeRobot (simulated robot learning)

```bash
pip install "lerobot[aloha,pusht]"
TASK=transfer_cube DEVICE=cuda ./training/lerobot/train_policy.sh                    # ACT on ALOHA sim
POLICY=lerobot/act_aloha_sim_transfer_cube_human TASK=transfer_cube ./training/lerobot/eval_amx.sh   # CPU/AMX eval
python training/lerobot/report.py
```

LeRobot's CLI changes between releases; the scripts try `lerobot-train` and fall back to `python -m lerobot.scripts.train`.

## Alternatives (proposed)

| Need | Options |
|---|---|
| Training framework | PyTorch (default) · PyTorch Lightning · Hugging Face Transformers/TRL/PEFT · JAX/Flax · Keras 3 (torch/JAX backend) · ONNX Runtime Training |
| Hardware for training | NVIDIA CUDA · AMD ROCm · Intel Gaudi / Arc / Data Center GPU (`xpu`) · Apple MPS · Xeon CPU with AMX BF16 (fine for Tier A and vision) |
| CPU/AMX inference | OpenVINO (default) · ONNX Runtime (oneDNN EP) · PyTorch native BF16 / `torch.compile` · llama.cpp (AMX) · vLLM CPU backend · SGLang CPU |
| LLM serving | OpenVINO Model Server · llama.cpp server · vLLM (CPU) · Ollama (llama.cpp) |
| Robot simulation | LeRobot (gym-aloha / gym-pusht, MuJoCo) · Gazebo Harmonic + ROS 2 · MuJoCo / MJX · Genesis · Isaac Sim (needs NVIDIA GPU: not for the no-GPU edge) |

Intel Extension for PyTorch is being retired upstream; its CPU optimisations are in native PyTorch (oneDNN, AMX
BF16 autocast) and OpenVINO, which is what this add-on uses.
