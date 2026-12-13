#!/bin/bash
# Standard protocol on CICIoV2024 (decimal CSVs), row split: the files hold no capture or time identifiers, and each file is one class,
# so there is nothing to hold out (a file split would remove a whole class). 15 paired seeds, pool 5000, warm start 3, constant cost.
#  ciov_row_*   : features ID + DATA_0..7        ciov_noid_* : DATA_0..7 only (is an attack detectable without the CAN ID?)
# Prevalence: natural (13.1% attacks) and 5%.
# usage (repo root, venv active; first: python3 ciciov/ciciov_build.py datasets/CIC-IoV2024 --out results):  caffeinate bash ciciov/run_ciciov.sh   (resumable)
export PYTHONWARNINGS=ignore
run () { name="$1"; csv="$2"; shift 2
  echo "=== $name ==="
  python3 -W ignore -m v56.run_v56 --datasets modbuswin --modbus-csv "$csv" --pool-size 5000 --runs 15 --seed-attacks 3 --constant-cost \
    --strategies random greedy abc bams_abc ga --out "results/$name" "$@" 2>&1 | grep -v -E "warnings.warn|UserWarning" | tail -1
  python3 analysis/paper_tables.py "results/$name" --dataset modbuswin --inspections 395
}
run ciov_row_nat   results/ciciov_bench/windows.csv
run ciov_row_a05   results/ciciov_bench/windows.csv --attack-fraction 0.05
run ciov_noid_nat  results/ciciov_bench_noid/windows.csv
run ciov_noid_a05  results/ciciov_bench_noid/windows.csv --attack-fraction 0.05
