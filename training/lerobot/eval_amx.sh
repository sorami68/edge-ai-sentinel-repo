#!/usr/bin/env bash
# Evaluate a LeRobot policy on the edge CPU (no GPU), BF16 autocast -> AMX on Xeon 4th gen+.
#   POLICY=outputs/lerobot/transfer_cube/checkpoints/last/pretrained_model TASK=transfer_cube ./training/lerobot/eval_amx.sh
# Writes outputs/lerobot/eval_<task>/eval_info.json (success rate, rewards); training/lerobot/report.py summarises it.
set -euo pipefail
TASK=${TASK:-transfer_cube}
POLICY=${POLICY:?set POLICY to a pretrained_model dir or a hub id, e.g. lerobot/act_aloha_sim_transfer_cube_human}
N=${N:-10}
case "$TASK" in
  transfer_cube) ENV=(--env.type=aloha --env.task=AlohaTransferCube-v0) ;;
  insertion)     ENV=(--env.type=aloha --env.task=AlohaInsertion-v0) ;;
  pusht)         ENV=(--env.type=pusht) ;;
esac
export ONEDNN_MAX_CPU_ISA=${ONEDNN_MAX_CPU_ISA:-AVX512_CORE_AMX}   # let oneDNN pick AMX kernels
export OMP_NUM_THREADS=${OMP_NUM_THREADS:-8}                       # the robot VM's reserved cores
ARGS=(--policy.path="$POLICY" "${ENV[@]}" --eval.n_episodes="$N" --eval.batch_size=1 --policy.device=cpu
      --policy.use_amp=true --output_dir="outputs/lerobot/eval_$TASK")
if command -v lerobot-eval >/dev/null; then lerobot-eval "${ARGS[@]}"; else python -m lerobot.scripts.eval "${ARGS[@]}"; fi
python "$(dirname "$0")/report.py" "outputs/lerobot/eval_$TASK"
