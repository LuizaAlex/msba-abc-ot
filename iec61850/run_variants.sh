#!/bin/bash
# Step 5: window-design robustness runs under constant cost. Resumable: finished seeds are skipped.
# usage (repo root, venv active; first build the three window sets, see README):  caffeinate bash iec61850/run_variants.sh
export PYTHONWARNINGS=ignore

run_one () {
  name="$1"; windows="$2"; pool="$3"; shift 3
  echo "=== $name ==="
  python3 -W ignore -m v56.run_v56 --datasets modbuswin --modbus-csv "$windows/windows.csv" --group-split \
    --pool-size "$pool" "$@" --runs 15 --seed-attacks 3 --constant-cost \
    --strategies random greedy abc bams_abc ga --out "results/$name" 2>&1 \
    | grep -v -E "warnings.warn|UserWarning" | tail -1
}

run_one iecv_w005_nat results/iec61850_w005 5000
run_one iecv_w005_a05 results/iec61850_w005 5000 --attack-fraction 0.05
run_one iecv_w05_nat  results/iec61850_w05  2000
run_one iecv_w05_a05  results/iec61850_w05  2000 --attack-fraction 0.05
run_one iecv_ns_nat   results/iec61850_windows_nosynch 5000
run_one iecv_ns_a05   results/iec61850_windows_nosynch 5000 --attack-fraction 0.05

for r in iecv_w005_nat iecv_w005_a05 iecv_w05_nat iecv_w05_a05 iecv_ns_nat iecv_ns_a05; do
  python3 analysis/paper_tables.py "results/$r" --dataset modbuswin --inspections 395
done
