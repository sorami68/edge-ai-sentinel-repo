#!/usr/bin/env bash
# Train the pick-and-place skill of the robot cell with LeRobot (Hugging Face), in simulation.
# Train anywhere PyTorch runs; evaluate/deploy on the edge CPU with AMX (eval_amx.sh).
#
#   TASK=transfer_cube DEVICE=cuda ./training/lerobot/train_policy.sh     # ACT on ALOHA sim (MuJoCo), ~2-4 h on one GPU
#   TASK=pusht DEVICE=cpu STEPS=5000 ./training/lerobot/train_policy.sh   # Diffusion on PushT, CPU smoke run
#
# Install: pip install "lerobot[aloha,pusht]"   (Python 3.10+, MuJoCo is pulled in by gym-aloha)
set -euo pipefail
TASK=${TASK:-transfer_cube}
DEVICE=${DEVICE:-cuda}
STEPS=${STEPS:-100000}
OUT=${OUT:-outputs/lerobot/$TASK}
case "$TASK" in
  transfer_cube) ARGS=(--policy.type=act --env.type=aloha --env.task=AlohaTransferCube-v0
                       --dataset.repo_id=lerobot/aloha_sim_transfer_cube_human) ;;
  insertion)     ARGS=(--policy.type=act --env.type=aloha --env.task=AlohaInsertion-v0
                       --dataset.repo_id=lerobot/aloha_sim_insertion_human) ;;
  pusht)         ARGS=(--policy.type=diffusion --env.type=pusht --dataset.repo_id=lerobot/pusht) ;;
  *) echo "TASK must be transfer_cube | insertion | pusht"; exit 2 ;;
esac
COMMON=(--policy.device="$DEVICE" --output_dir="$OUT" --steps="$STEPS" --batch_size="${BATCH:-8}"
        --eval_freq="${EVAL_FREQ:-20000}" --save_freq="${SAVE_FREQ:-20000}" --wandb.enable=false --policy.push_to_hub=false)
if command -v lerobot-train >/dev/null; then
  lerobot-train "${ARGS[@]}" "${COMMON[@]}"
else  # older LeRobot releases
  python -m lerobot.scripts.train "${ARGS[@]}" "${COMMON[@]}"
fi
echo "checkpoint: $OUT/checkpoints/last/pretrained_model"
