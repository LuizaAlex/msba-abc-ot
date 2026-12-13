#!/bin/bash
# Standard protocol on the CIC Modbus 2023 compromised-SCADA window benchmark (15 seeds 2026-2040,
# pool 5000, warm start 3 attacks, constant cost, five strategies). Natural prevalence and 5% attacks.
# usage (from the repo root):  caffeinate bash modbus/run_modbus_cs.sh        (resumable)
export PYTHONWARNINGS=ignore
W=results/modbus_cs_windows/windows.csv
for spec in "mbcs_nat:" "mbcs_a05:--attack-fraction 0.05"; do
  name="${spec%%:*}"; extra="${spec#*:}"
  echo "=== $name ==="
  python3 -W ignore -m v56.run_v56 --datasets modbuswin --modbus-csv "$W" --group-split \
    --pool-size 5000 $extra --runs 15 --seed-attacks 3 --constant-cost \
    --strategies random greedy abc bams_abc ga --out "results/$name" 2>&1 \
    | grep -v -E "warnings.warn|UserWarning" | tail -1
  python3 analysis/paper_tables.py "results/$name" --dataset modbuswin --inspections 395
done
