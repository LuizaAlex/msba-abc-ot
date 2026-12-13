#!/bin/bash
# Step A: attack types found (needs the finished mbcs_nat / mbcs_a05 runs).
# Step B: window-design robustness: rebuild the windows at 5 s and 30 s and rerun the standard protocol.
# usage (repo root, venv active):  caffeinate bash modbus/run_modbus_next.sh      (resumable)
export PYTHONWARNINGS=ignore
ROOT="datasets/CIC-Modbus2023/Modbus Dataset"
PCAPS=attack/compromised-scada/substation-wide-capture
LOGS="attack/compromised-scada/attack logs"
W10=results/modbus_cs_windows/windows.csv

echo "##### A. attack types found #####"
for r in mbcs_nat mbcs_a05; do
  echo "--- $r ---"
  python3 -W ignore analysis/type_recall.py "results/$r" "$W10"
done

echo "##### B. window design #####"
run_one () {   # name windows_csv pool [extra flags]
  name="$1"; csv="$2"; pool="$3"; shift 3
  echo "=== $name ==="
  python3 -W ignore -m v56.run_v56 --datasets modbuswin --modbus-csv "$csv" --group-split \
    --pool-size "$pool" "$@" --runs 15 --seed-attacks 3 --constant-cost \
    --strategies random greedy abc bams_abc ga --out "results/$name" 2>&1 \
    | grep -v -E "warnings.warn|UserWarning" | tail -1
  python3 analysis/paper_tables.py "results/$name" --dataset modbuswin --inspections 395
}
for w in 5 30; do
  out="results/modbus_cs_w$w"
  if [ ! -f "$out/windows.csv" ]; then
    python3 -W ignore modbus/modbus_windows.py "$ROOT" --pcap-dir "$PCAPS" --log-dir "$LOGS" --window $w --out "$out" 2>&1 | grep -E "windows|features|groups"
  fi
done
run_one mbcs_w5_nat   results/modbus_cs_w5/windows.csv  5000
run_one mbcs_w5_a05   results/modbus_cs_w5/windows.csv  5000 --attack-fraction 0.05
run_one mbcs_w30_nat  results/modbus_cs_w30/windows.csv 3000
run_one mbcs_w30_a05  results/modbus_cs_w30/windows.csv 3000 --attack-fraction 0.05
