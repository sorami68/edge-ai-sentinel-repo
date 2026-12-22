PY ?= python
export SENTINEL_ATTESTATION ?= simulated

.PHONY: install train train-vision scenarios test serve bench amx opa-test docker lab-lite lab vm-seed vm-netsetup vm-up vm-status vm-e2e clean

install:
	$(PY) -m pip install -e ".[serve,amx,train,test]"

train:
	$(PY) -m training.train_tier_a --quick

train-vision:
	$(PY) -m training.train_vision --quick

scenarios:
	sentinel scenario run all --json var/scenarios.json

test:
	$(PY) -m pytest -q

serve:
	sentinel serve

bench:
	$(PY) -m training.bench_amx

amx:
	sentinel amx-check

opa-test:
	opa test deploy/opa -v

docker:
	docker build -f deploy/docker/Dockerfile -t edge-sentinel:0.9 .

lab-lite:
	sudo deploy/ubuntu/install.sh --profile lite

lab:
	sudo deploy/ubuntu/install.sh --profile lab --with-suricata

# virtual machines (VMware Workstation or Fusion; see docs/DEPLOY-VIRTUAL.md)
vm-seed:
	$(PY) deploy/virtual/edgelab.py seed

vm-netsetup:
	$(PY) deploy/virtual/edgelab.py netsetup

vm-up:
	$(PY) deploy/virtual/edgelab.py up

vm-status:
	$(PY) deploy/virtual/edgelab.py status

vm-e2e:
	$(PY) deploy/virtual/edgelab.py e2e

clean:
	rm -rf var/scenario_* var/models_np .pytest_cache
