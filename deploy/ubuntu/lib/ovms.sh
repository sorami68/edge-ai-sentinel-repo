#!/usr/bin/env bash
# OpenVINO Model Server (OpenAI-compatible /v3/chat/completions), CPU / AMX, via Docker.
# Model: an OpenVINO IR exported by training/llm/export.sh (var/llm/ov-int8), or a pre-converted model
# from the Hugging Face OpenVINO org (e.g. OpenVINO/Qwen2.5-7B-Instruct-int8-ov) with --source_model.
set -euo pipefail
DST=${1:-/opt/edge-sentinel}
command -v docker >/dev/null || { apt-get install -y docker.io; systemctl enable --now docker; }
docker pull openvino/model_server:latest
cat > /etc/systemd/system/sentinel-llm.service <<U
[Unit]
Description=Edge Sentinel Tier B LLM (OpenVINO Model Server)
After=docker.service
Requires=docker.service
[Service]
ExecStartPre=-/usr/bin/docker rm -f sentinel-llm
ExecStart=/usr/bin/docker run --rm --name sentinel-llm -p 127.0.0.1:8000:8000 -v $DST/var/llm:/models:ro \\
  -v $DST/var/llm/hf:/hf openvino/model_server:latest --rest_port 8000 --model_name sentinel-narrator \\
  \$OVMS_MODEL_ARGS \\
  --task text_generation --target_device CPU
EnvironmentFile=-/etc/edge-sentinel/llm.env
Restart=on-failure
[Install]
WantedBy=multi-user.target
U
[[ -f /etc/edge-sentinel/llm.env ]] || cat > /etc/edge-sentinel/llm.env <<E
# hub model (pre-converted INT8 IR); swap for your fine-tuned export:  OVMS_MODEL_ARGS=--model_path /models/ov-int8
OVMS_MODEL_ARGS=--source_model OpenVINO/Qwen2.5-7B-Instruct-int8-ov --model_repository_path /hf
E
systemctl daemon-reload; systemctl enable --now sentinel-llm
