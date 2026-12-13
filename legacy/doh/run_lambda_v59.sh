#!/usr/bin/env bash
# Run from project root: bash run_lambda_v59.sh [2|15]
# Separate output directories prevent stale run_*.json reuse across lambda values.
set -euo pipefail
RUNS="${1:-2}"
if [[ "$RUNS" != "2" && "$RUNS" != "15" ]]; then echo 'Usage: bash run_lambda_v59.sh [2|15]' >&2; exit 2; fi
for LAMBDA in 0 1 10 25; do
  echo "=== Lambda ${LAMBDA}, seeds ${RUNS} ==="
  python -m v56.run_v56 \
    --datasets dohbrw2020 --runs "$RUNS" --seed 2026 \
    --strategies abc bams_abc greedy topb \
    --refs bams_abc \
    --pool-size 10000 --attack-fraction 0.10 \
    --gamma 0 --lamb "$LAMBDA" \
    --out "results/v59_lambda_doh_L${LAMBDA}"
done
