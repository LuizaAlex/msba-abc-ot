#!/bin/bash
# Standard protocol on the DoHBrw-2020 layer-2 benchmark (benign DoH vs malicious DoH), 15 paired seeds, warm start 3, constant cost.
# Primary: leave-capture-out. Each seed holds out one benign capture and one tunnelling tool (doh/holdout_pairs.txt cycles through the
#   6 combinations), so train and test never share a capture. Pool 3000 (the benign side of the training captures can be as small as
#   3,485 rows: Chrome). Continuity: the original stratified row split, pool 5000.
# Prevalence: 5% malicious and the natural 92.7% malicious (inverted: here the benign class is the rare one).
# usage (repo root, venv active; first: python3 doh/doh_build.py datasets/CIC-DoHBrw2020):  caffeinate bash doh/run_doh.sh   (resumable)
export PYTHONWARNINGS=ignore
run () {  # name csv pool extra...
  name="$1"; csv="$2"; pool="$3"; shift 3
  echo "=== $name ==="
  python3 -W ignore -m v56.run_v56 --datasets modbuswin --modbus-csv "$csv" --pool-size "$pool" --runs 15 --seed-attacks 3 --constant-cost \
    --strategies random greedy abc bams_abc ga --out "results/$name" "$@" 2>&1 | grep -v -E "warnings.warn|UserWarning" | tail -1
  python3 analysis/paper_tables.py "results/$name" --dataset modbuswin --inspections 395
}
C=results/doh_bench_byepoch/windows.csv
run doh_cap_a05  $C 3000 --group-split --holdout-file doh/holdout_pairs.txt --attack-fraction 0.05
run doh_cap_nat  $C 3000 --group-split --holdout-file doh/holdout_pairs.txt
run doh_row_a05  results/doh_bench/windows.csv 5000 --attack-fraction 0.05
run doh_row_nat  results/doh_bench/windows.csv 5000
