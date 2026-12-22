"""LoRA fine-tune of the Tier B narrator. Plain PyTorch + Hugging Face: trains anywhere.

  # GPU workstation / cloud (CUDA or ROCm), the usual place for a 7-8B model:
  python -m training.llm.finetune_lora --base Qwen/Qwen2.5-7B-Instruct --device cuda --epochs 2
  # Intel GPU (XPU) or Gaudi via optimum-habana: same script, --device xpu
  # CPU with AMX (BF16) works for small bases or short runs, e.g. a smoke test:
  python -m training.llm.finetune_lora --base Qwen/Qwen2.5-0.5B-Instruct --device cpu --max-steps 30
Output: var/llm/merged/ (LoRA merged into the base) -> training/llm/export.sh -> OpenVINO INT8/INT4 or GGUF.

Base model choices (permissive licences, 7-8B, run INT8 on AMX): Qwen2.5-7B-Instruct (Apache-2.0),
IBM Granite-3.x-8B-Instruct (Apache-2.0), Mistral-7B-Instruct-v0.3 (Apache-2.0), Llama-3.1-8B-Instruct
(Llama licence). Small ones for edge-only or tests: Qwen2.5-0.5B/1.5B, Phi-3.5-mini (MIT).
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="Qwen/Qwen2.5-7B-Instruct")
    ap.add_argument("--data", default=str(ROOT / "var" / "llm" / "sft.jsonl"))
    ap.add_argument("--out", default=str(ROOT / "var" / "llm"))
    ap.add_argument("--device", default="cuda")
    ap.add_argument("--epochs", type=float, default=2)
    ap.add_argument("--max-steps", type=int, default=-1)
    ap.add_argument("--lr", type=float, default=2e-4)
    ap.add_argument("--rank", type=int, default=16)
    ap.add_argument("--max-len", type=int, default=1536)
    ap.add_argument("--batch", type=int, default=4)
    a = ap.parse_args(argv)

    import torch
    from peft import LoraConfig, get_peft_model
    from transformers import AutoModelForCausalLM, AutoTokenizer, Trainer, TrainingArguments

    tok = AutoTokenizer.from_pretrained(a.base)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    dtype = torch.bfloat16 if a.device in ("cuda", "cpu", "xpu") else torch.float32
    model = AutoModelForCausalLM.from_pretrained(a.base, torch_dtype=dtype)
    model = get_peft_model(model, LoraConfig(r=a.rank, lora_alpha=2 * a.rank, lora_dropout=0.05, task_type="CAUSAL_LM",
                                             target_modules=["q_proj", "k_proj", "v_proj", "o_proj",
                                                             "gate_proj", "up_proj", "down_proj"]))
    model.print_trainable_parameters()

    rows = [json.loads(x) for x in Path(a.data).read_text(encoding="utf-8").splitlines()]

    def encode(r):
        msgs = r["messages"]
        prompt = tok.apply_chat_template(msgs[:-1], tokenize=False, add_generation_prompt=True)
        full = prompt + msgs[-1]["content"] + tok.eos_token
        p_ids = tok(prompt, add_special_tokens=False)["input_ids"]
        ids = tok(full, add_special_tokens=False)["input_ids"][:a.max_len]
        labels = ([-100] * len(p_ids) + ids[len(p_ids):])[:len(ids)]     # learn the answer only
        return {"input_ids": ids, "labels": labels}

    data = [encode(r) for r in rows]

    def collate(batch):
        n = max(len(b["input_ids"]) for b in batch)
        ids = torch.full((len(batch), n), tok.pad_token_id)
        lab = torch.full((len(batch), n), -100)
        att = torch.zeros((len(batch), n), dtype=torch.long)
        for i, b in enumerate(batch):
            L = len(b["input_ids"])
            ids[i, :L] = torch.tensor(b["input_ids"])
            lab[i, :L] = torch.tensor(b["labels"])
            att[i, :L] = 1
        return {"input_ids": ids, "labels": lab, "attention_mask": att}

    args = TrainingArguments(output_dir=str(Path(a.out) / "lora"), num_train_epochs=a.epochs, max_steps=a.max_steps,
                             per_device_train_batch_size=a.batch, gradient_accumulation_steps=4, learning_rate=a.lr,
                             lr_scheduler_type="cosine", warmup_ratio=0.03, logging_steps=10, save_strategy="no",
                             bf16=dtype == torch.bfloat16, report_to=[], remove_unused_columns=False,
                             use_cpu=a.device == "cpu")
    Trainer(model=model, args=args, train_dataset=data, data_collator=collate).train()
    merged = model.merge_and_unload()
    out = Path(a.out) / "merged"
    merged.save_pretrained(out, safe_serialization=True)
    tok.save_pretrained(out)
    print(f"[lora] merged model -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
