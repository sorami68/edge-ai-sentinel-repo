# Contributing

1. Read `docs/ARCHITECTURE.md` and the guide in `docs/` first.
2. Create a virtual environment and install: `pip install -e ".[serve,test]" pycdlib`
   (add `amx,train` for OpenVINO and PyTorch).
3. Before opening a pull request, run what CI runs:

   ```bash
   export SENTINEL_ATTESTATION=simulated
   pytest -q
   python -m training.train_tier_a --quick && sentinel scenario run all
   opa test deploy/opa -v                       # if OPA is installed
   ```

4. Any change to the policy gate, the ladder, the actuators or the audit chain needs a scenario or test that
   shows the guard still fails closed.
5. Scripts that run inside the Ubuntu VMs must keep LF line endings (`.gitattributes` enforces it).
