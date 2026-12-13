#!/bin/bash
# Does a greedy share exist at which the hybrid matches Greedy's yield on CICIoV2024 while keeping the higher held-out F1?
# rho_g 60/80 and the random-fill control, natural and 5% (ID + bytes), standard protocol. Compare with Greedy on attacks and F1.
# usage (repo root, venv active):  caffeinate bash ciciov/run_ciciov_window.sh     (resumable)
export PYTHONWARNINGS=ignore
STRATS="greedy abc bams_abc bams_rg60 bams_rg80 mix_rand40 ga"
for spec in "ciov_win_nat:" "ciov_win_a05:--attack-fraction 0.05"; do
  name="${spec%%:*}"; extra="${spec#*:}"; echo "=== $name ==="
  python3 -W ignore -m v56.run_v56 --datasets modbuswin --modbus-csv results/ciciov_bench/windows.csv --pool-size 5000 $extra \
    --runs 15 --seed-attacks 3 --constant-cost --strategies $STRATS --out "results/$name" 2>&1 | grep -v -E "warnings.warn|UserWarning" | tail -1
  python3 -W ignore analysis/ablation_table.py "results/$name" --ref greedy --order greedy abc bams_abc bams_rg60 bams_rg80 mix_rand40 ga
done
