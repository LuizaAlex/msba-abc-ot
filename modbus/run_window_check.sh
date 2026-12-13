#!/bin/bash
# Confirmation test for the one window where the hybrid beat Greedy in the existing results:
# held-out F1 averaged over the inspection curve (f1_test_mean) at 5% attacks on Modbus (+0.09, same final F1, rho_g 80% with equal yield).
# Pre-specified comparison: bams_rg80 (and the default bams_abc) minus greedy on f1_test_mean, 15 paired seeds.
#   (1) Modbus 10 s windows, FRESH seeds 2041-2055 (never used before)
#   (2) IEC 61850 12-event windows, 5% attacks, seeds 2026-2040 (independent dataset)
# usage (repo root, venv active):  caffeinate bash modbus/run_window_check.sh     (resumable)
export PYTHONWARNINGS=ignore
STRATS="greedy bams_abc bams_rg60 bams_rg80"
run () { name="$1"; csv="$2"; shift 2
  echo "=== $name ==="
  python3 -W ignore -m v56.run_v56 --datasets modbuswin --modbus-csv "$csv" --group-split --pool-size 5000 --attack-fraction 0.05 \
    --runs 15 --seed-attacks 3 --constant-cost --strategies $STRATS --out "results/$name" "$@" 2>&1 | grep -v -E "warnings.warn|UserWarning" | tail -1
  python3 -W ignore analysis/ablation_table.py "results/$name" --ref greedy --order greedy bams_abc bams_rg60 bams_rg80
}
run mbcs_check_seeds results/modbus_cs_windows/windows.csv --seed 2041
run iecw12_check     results/iec61850_windows_12ev/windows.csv
