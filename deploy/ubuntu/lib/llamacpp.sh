#!/usr/bin/env bash
# llama.cpp server, CPU only. GGML_NATIVE=ON compiles for the host ISA: on Xeon 4th gen+ that enables the AMX kernels.
set -euo pipefail
DST=${1:-/opt/edge-sentinel}
apt-get install -y cmake libcurl4-openssl-dev
[[ -d /opt/llama.cpp ]] || git clone --depth 1 https://github.com/ggml-org/llama.cpp /opt/llama.cpp
cmake -S /opt/llama.cpp -B /opt/llama.cpp/build -DGGML_NATIVE=ON -DCMAKE_BUILD_TYPE=Release
cmake --build /opt/llama.cpp/build -j"$(nproc)" --target llama-server
MODEL=${LLM_GGUF:-$DST/var/llm/model-q8_0.gguf}
if [[ ! -f $MODEL ]]; then
  echo "[llm] no GGUF yet: fine-tune + training/llm/export.sh gguf-q8, or download a Q8_0 GGUF of Qwen2.5-7B-Instruct to $MODEL"
fi
sed "s#@MODEL@#$MODEL#" "$DST/deploy/ubuntu/systemd/sentinel-llm-llamacpp.service.in" > /etc/systemd/system/sentinel-llm.service
sed -i 's#endpoint: http://127.0.0.1:8000/v3#endpoint: http://127.0.0.1:8080/v1#' /etc/edge-sentinel/plant.yaml
systemctl daemon-reload; systemctl enable sentinel-llm; [[ -f $MODEL ]] && systemctl restart sentinel-llm || true
