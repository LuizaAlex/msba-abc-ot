#!/bin/bash
# Standard protocol on CICMalAnal2017 WINDOWS (60 s windows of each app capture, 123 aggregate features, 36,471 windows, 48.7% malware, 74 groups).
# Why windows: single flows carry almost no signal (RF AUC 0.65, 0.56 with 395 labels) and malware captures are mostly ordinary background flows;
# 60 s windows reach AUC 0.86-0.88 under leave-file / leave-family splits.
#  cmw_fam_*: leave-group-out (primary)   cmw_row_*: row split (continuity)   Prevalence: 5% and natural.
# usage (repo root, venv active; first: python3 cicmal/cicmal_windows.py datasets/CIC-MalAnal2017/extracted --out results/cicmal_win60 --win 60):
#        caffeinate bash cicmal/run_cicmal_win.sh   (resumable)
export PYTHONWARNINGS=ignore
run () { name="$1"; shift
  echo "=== $name ==="
  python3 -W ignore -m v56.run_v56 --datasets modbuswin --modbus-csv results/cicmal_win60/windows.csv --pool-size 5000 --runs 15 --seed-attacks 3 --constant-cost \
    --strategies random greedy abc bams_abc bams_rg60 bams_rg80 ga --out "results/$name" "$@" 2>&1 | grep -v -E "warnings.warn|UserWarning" | tail -1
  python3 analysis/paper_tables.py "results/$name" --dataset modbuswin --inspections 395
  python3 -W ignore analysis/ablation_table.py "results/$name" --ref greedy --order greedy abc bams_abc bams_rg60 bams_rg80 ga
}
run cmw_fam_a05 --group-split --attack-fraction 0.05
run cmw_fam_nat --group-split
run cmw_row_a05 --attack-fraction 0.05
run cmw_row_nat
