#!/usr/bin/env bash
# Export the fine-tuned Tier B model for CPU-only serving on Intel Xeon with AMX.
#   MODEL=var/llm/merged  ./training/llm/export.sh openvino-int8   -> var/llm/ov-int8   (OpenVINO Model Server)
#   MODEL=var/llm/merged  ./training/llm/export.sh openvino-int4   -> var/llm/ov-int4   (lower memory, ~same quality for 7-8B)
#   MODEL=var/llm/merged  ./training/llm/export.sh gguf-q8         -> var/llm/model-q8_0.gguf (llama.cpp)
# No fine-tune yet? Point MODEL at a hub id (e.g. Qwen/Qwen2.5-7B-Instruct) and use the base model.
set -euo pipefail
MODEL=${MODEL:-var/llm/merged}
OUT=${OUT:-var/llm}
case "${1:-openvino-int8}" in
  openvino-int8)
    optimum-cli export openvino --model "$MODEL" --task text-generation-with-past --weight-format int8 "$OUT/ov-int8" ;;
  openvino-int4)
    optimum-cli export openvino --model "$MODEL" --task text-generation-with-past --weight-format int4 \
      --group-size 128 --ratio 0.8 --sym "$OUT/ov-int4" ;;
  gguf-q8)
    LLAMA=${LLAMA_CPP:-/opt/llama.cpp}
    python "$LLAMA/convert_hf_to_gguf.py" "$MODEL" --outtype q8_0 --outfile "$OUT/model-q8_0.gguf" ;;
  *) echo "usage: $0 openvino-int8|openvino-int4|gguf-q8"; exit 2 ;;
esac
echo "exported -> $OUT"
