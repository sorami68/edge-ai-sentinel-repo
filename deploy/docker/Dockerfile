# Edge AI Sentinel add-on: one image for the Sentinel, collectors and plant apps (CPU only, AMX via OpenVINO).
#   docker build -f deploy/docker/Dockerfile -t edge-sentinel:0.9 .
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
RUN apt-get update && apt-get install -y --no-install-recommends libpcap0.8 tini && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/edge-sentinel
COPY pyproject.toml README.md ./
COPY edgesentinel ./edgesentinel
COPY apps ./apps
COPY training ./training
COPY config ./config
COPY scenarios ./scenarios
RUN pip install torch --index-url https://download.pytorch.org/whl/cpu \
 && pip install ".[serve,amx,train,lab]" \
 && useradd -r -u 10001 -d /opt/edge-sentinel sentinel \
 && mkdir -p var models && chown -R sentinel /opt/edge-sentinel
USER sentinel
# Bake signed Tier A models at build time (rebuild or mount /opt/edge-sentinel/models to replace them)
ARG SENTINEL_SIGNING_KEY=build-time-key-replace-at-runtime
RUN SENTINEL_SIGNING_KEY=$SENTINEL_SIGNING_KEY python -m training.train_tier_a --out models --quick \
 && SENTINEL_SIGNING_KEY=$SENTINEL_SIGNING_KEY SENTINEL_ATTESTATION=simulated sentinel scenario run all
RUN python -m training.train_vision --out models --quick
EXPOSE 8443
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["sentinel", "serve", "--host", "0.0.0.0", "--port", "8443"]
