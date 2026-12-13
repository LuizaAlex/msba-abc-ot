#!/bin/bash
# Confirmation of the CICIoV2024 window found in ciov_win_a05: MSBA-ABC with rho_g 80% against Greedy at 5% attacks
# (more attacks, higher held-out F1). Pre-specified comparison: bams_rg80 minus greedy on attacks found, discovery AUC and F1.
#   (1) ID + bytes, FRESH seeds 2041-2055      (2) bytes only (no ID), seeds 2026-2040
# usage (repo root, venv active):  caffeinate bash ciciov/run_ciciov_check.sh     (resumable)
export PYTHONWARNINGS=ignore
run () { name="$1"; csv="$2"; shift 2
  echo "=== $name ==="
  python3 -W ignore -m v56.run_v56 --datasets modbuswin --modbus-csv "$csv" --pool-size 5000 --attack-fraction 0.05 --runs 15 --seed-attacks 3 \
    --constant-cost --strategies greedy bams_abc bams_rg60 bams_rg80 --out "results/$name" "$@" 2>&1 | grep -v -E "warnings.warn|UserWarning" | tail -1
  python3 -W ignore analysis/ablation_table.py "results/$name" --ref greedy --order greedy bams_abc bams_rg60 bams_rg80
}
run ciov_check_seeds results/ciciov_bench/windows.csv --seed 2041
run ciov_check_noid  results/ciciov_bench_noid/windows.csv
