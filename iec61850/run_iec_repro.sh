#!/bin/bash
# Reproduction check of the IEC 61850 SV result in the clean repository (12 event files, natural prevalence, constant cost).
# Expected from the original project (results/iecw12_nat): MSBA-ABC minus ABC +19,038, minus Random +37,697,
# minus Greedy -18,081, minus GA -15,522 (discovery AUC, 15 paired seeds).
# usage (repo root, venv active):  caffeinate bash iec61850/run_iec_repro.sh      (resumable)
export PYTHONWARNINGS=ignore
OUT=results/iec61850_windows_12ev
if [ ! -f "$OUT/windows.csv" ]; then
  python3 -W ignore iec61850/iec61850_sv_windows.py datasets/CIC-IEC61850 --out "$OUT" 2>&1 | tail -8
fi
for spec in "iecw12_nat:" "iecw12_a05:--attack-fraction 0.05"; do
  name="${spec%%:*}"; extra="${spec#*:}"
  echo "=== $name ==="
  python3 -W ignore -m v56.run_v56 --datasets modbuswin --modbus-csv "$OUT/windows.csv" --group-split \
    --pool-size 5000 $extra --runs 15 --seed-attacks 3 --constant-cost \
    --strategies random greedy abc bams_abc ga --out "results/$name" 2>&1 \
    | grep -v -E "warnings.warn|UserWarning" | tail -1
  python3 analysis/paper_tables.py "results/$name" --dataset modbuswin --inspections 395
done
