#!/bin/bash
# Redundancy penalty (lambda) on the rebuilt DoHBrw-2020, 5% malicious, leave-capture-out, standard protocol.
# usage (repo root, venv active):  caffeinate bash doh/run_doh_lambda.sh     (resumable)
export PYTHONWARNINGS=ignore
S="greedy topb abc bams_abc ga"
for l in 0 0.5 1; do
  name=doh_lam_l$l; echo "=== $name ==="
  python3 -W ignore -m v56.run_v56 --datasets modbuswin --modbus-csv results/doh_bench_byepoch/windows.csv --group-split \
    --holdout-file doh/holdout_pairs.txt --pool-size 3000 --attack-fraction 0.05 --runs 15 --seed-attacks 3 --constant-cost \
    --lamb $l --strategies $S --out "results/$name" 2>&1 | grep -v -E "warnings.warn|UserWarning" | tail -1
done
python3 -W ignore analysis/sweep_table.py results/doh_lam_l0="l0" results/doh_lam_l0.5="l0.5" results/doh_lam_l1="l1"
