#!/bin/bash
# Leave-capture-out: windows are grouped by whole capture file (no 10-minute blocks), so test files are never seen in training.
# usage (repo root, venv active):  caffeinate bash modbus/run_modbus_byfile.sh      (resumable)
export PYTHONWARNINGS=ignore
ROOT="datasets/CIC-Modbus2023/Modbus Dataset"
OUT=results/modbus_cs_byfile
if [ ! -f "$OUT/windows.csv" ]; then
  python3 -W ignore modbus/modbus_windows.py "$ROOT" --pcap-dir attack/compromised-scada/substation-wide-capture \
    --log-dir "attack/compromised-scada/attack logs" --window 10 --block 100000000 --out "$OUT" 2>&1 | grep -E "windows|groups"
fi
for spec in "mbcs_file_nat:" "mbcs_file_a05:--attack-fraction 0.05"; do
  name="${spec%%:*}"; extra="${spec#*:}"
  echo "=== $name ==="
  python3 -W ignore -m v56.run_v56 --datasets modbuswin --modbus-csv "$OUT/windows.csv" --group-split \
    --pool-size 5000 $extra --runs 15 --seed-attacks 3 --constant-cost \
    --strategies random greedy abc bams_abc ga --out "results/$name" 2>&1 \
    | grep -v -E "warnings.warn|UserWarning" | tail -1
  python3 analysis/paper_tables.py "results/$name" --dataset modbuswin --inspections 395
done
