# models/

Generated, not committed. `python -m training.train_tier_a --quick` (and `training.train_vision`) write the
Tier A autoencoders and the vision model here as NumPy, ONNX and OpenVINO IR (FP32 and INT8), with
`model_card.json` and a `manifest.json` signed with `SENTINEL_SIGNING_KEY`. The installer trains them on every
target, so each deployment has its own signed manifest.
